# Tenant isolation integration check (against the running compose stack).
#
# Purpose: prove that tenant 1's user cannot read or act on tenant 2's resources, and
# that listing endpoints do not leak cross-tenant data (data-level assertions, not just
# HTTP status codes). Exits non-zero when any assertion fails, so CI can gate on it.
#
# Usage:  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tenant-isolation-check.ps1
#
# Notes:
#  - Credentials are read from ../.env and never printed.
#  - Test data is seeded idempotently (scripts/tenant-isolation-seed.sql) and can be
#    rolled back by deleting rows whose code/business_task_id/title start with 'SEED-'/'seed '.

$ErrorActionPreference = 'Continue'
$scriptsDir = $PSScriptRoot
$root = Split-Path $scriptsDir -Parent
$base = 'http://127.0.0.1'

$envMap = @{}
Get-Content (Join-Path $root '.env') -Encoding UTF8 | ForEach-Object {
    $l = $_.Trim()
    if ($l -eq '' -or $l.StartsWith('#') -or -not $l.Contains('=')) { return }
    $k, $v = $l.Split('=', 2)
    $envMap[$k.Trim()] = $v.Trim().Trim('"').Trim("'")
}
$mysqlUser = $envMap['MYSQL_USER']; $mysqlPass = $envMap['MYSQL_PASSWORD']; $mysqlDb = $envMap['MYSQL_DATABASE']

$script:pass = 0
$script:fail = 0

function Assert-Equal($name, $actual, $expected) {
    if ("$actual" -eq "$expected") { $script:pass++; Write-Output ("  [PASS] {0} = {1}" -f $name, $actual) }
    else { $script:fail++; Write-Output ("  [FAIL] {0}: expected {1}, got {2}" -f $name, $expected, $actual) }
}

function Assert-NotContains($name, $haystack, $needle) {
    if ("$haystack" -notlike "*$needle*") { $script:pass++; Write-Output ("  [PASS] {0} does not leak '{1}'" -f $name, $needle) }
    else { $script:fail++; Write-Output ("  [FAIL] {0} LEAKS '{1}'" -f $name, $needle) }
}

function Code([string]$url, [string[]]$extra = @()) {
    $a = @('-s', '-o', 'NUL', '-w', '%{http_code}') + $extra + @($url)
    return (& curl.exe @a)
}
function Body([string]$url, [string[]]$extra = @()) {
    $a = @('-s') + $extra + @($url)
    return (& curl.exe @a)
}

Write-Output '=== preflight: containers ==='
$ps = docker compose -f (Join-Path $root 'docker-compose.yml') ps --format '{{.Name}} {{.Status}}'
$unhealthy = $ps | Select-String -Pattern 'unhealthy|Restarting|Exit'
if ($unhealthy) { Write-Output '  [FAIL] some containers are not healthy:'; $unhealthy | ForEach-Object { '    ' + $_.Line }; exit 1 }
Write-Output '  [PASS] all containers healthy'

Write-Output '=== seed test data (idempotent) ==='
Get-Content (Join-Path $scriptsDir 'tenant-isolation-seed.sql') | docker exec -i opensca-mysql mysql -u"$mysqlUser" -p"$mysqlPass" -D "$mysqlDb" 2>$null
$ids = docker exec opensca-mysql mysql -N -B -u"$mysqlUser" -p"$mysqlPass" -D "$mysqlDb" -e "select p.id, p.code, (select st.id from scan_task st where st.project_id = p.id limit 1) as scan_id, (select f.id from finding f where f.project_id = p.id limit 1) as finding_id from project p where p.code in ('SEED-T1','SEED-T2') order by p.code;" 2>$null
$t1 = ($ids | Where-Object { $_ -match 'SEED-T1' }) -split "`t"
$t2 = ($ids | Where-Object { $_ -match 'SEED-T2' }) -split "`t"
"  tenant1: project={0} scan={1} finding={2}" -f $t1[0], $t1[2], $t1[3]
"  tenant2: project={0} scan={1} finding={2}" -f $t2[0], $t2[2], $t2[3]
$p1 = $t1[0]; $s1 = $t1[2]; $f1 = $t1[3]
$p2 = $t2[0]; $s2 = $t2[2]; $f2 = $t2[3]

Write-Output '=== login (tenant 1 admin) ==='
$lf = Join-Path $env:TEMP 'tenant-check-login.json'
[System.IO.File]::WriteAllText($lf, (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress))
$login = Body "$base/api/auth/login" @('-X', 'POST', '-H', 'Content-Type: application/json', '-d', "@$lf")
$tok = ($login | ConvertFrom-Json).token
if (-not $tok) { Write-Output '  [FAIL] login failed'; exit 1 }
Write-Output ("  [PASS] login ok (token length {0})" -f $tok.Length)
$auth = @('-H', "Authorization: Bearer $tok")

Write-Output '=== A. list endpoints must not leak other-tenant rows (data-level) ==='
foreach ($ep in @('projects', 'findings', 'scans', 'assets', 'sbom', 'reports', 'audit', 'suppliers')) {
    $code = Code ("$base/api/$ep") $auth
    $bodyText = Body ("$base/api/$ep") $auth
    Assert-Equal "GET /api/$ep status" $code '200'
    if ($ep -eq 'projects') { Assert-NotContains 'GET /api/projects' $bodyText 'SEED-T2' }
    if ($ep -eq 'findings') { Assert-NotContains 'GET /api/findings' $bodyText 'seed finding t2' }
}

Write-Output '=== B. direct access to other-tenant resources must be 404 ==='
Assert-Equal 'GET /api/projects/{t2}'            (Code "$base/api/projects/$p2" $auth) '404'
Assert-Equal 'GET /api/findings/{t2}'            (Code "$base/api/findings/$f2" $auth) '404'
Assert-Equal 'POST /api/ai/findings/{t2}/suggestion' (Code "$base/api/ai/findings/$f2/suggestion" (@('-X', 'POST') + $auth)) '404'
Assert-Equal 'GET /api/compliance/check/{t2scan}' (Code "$base/api/compliance/check/$s2" $auth) '404'
Assert-Equal 'GET /api/scans/{t2scan}'           (Code "$base/api/scans/$s2" $auth) '404'

Write-Output '=== C. own-tenant resources remain reachable (no over-blocking) ==='
Assert-Equal 'GET /api/projects/{t1}'            (Code "$base/api/projects/$p1" $auth) '200'
Assert-Equal 'GET /api/findings/{t1}'            (Code "$base/api/findings/$f1" $auth) '200'
Assert-Equal 'GET /api/compliance/check/{t1scan} (upstream absent -> 404 translated)' (Code "$base/api/compliance/check/$s1" $auth) '404'

Write-Output '=== D. upload bound to other-tenant project must be rejected ==='
$sample = Join-Path $env:TEMP 'tenant-check.jar'
[System.IO.File]::WriteAllBytes($sample, (1..512 | ForEach-Object { [byte]($_ % 256) }))
Assert-Equal 'POST /api/binary/upload (t2 project_id)' (Code "$base/api/binary/upload" (@('-F', "file=@$sample", '-F', "project_id=$p2") + $auth)) '404'

Write-Output '=== E. unauthenticated access must be 401 (defense in depth) ==='
foreach ($ep in @('projects', 'findings', 'scans', 'assets', 'compliance/controls')) {
    Assert-Equal "GET /api/$ep (no token)" (Code "$base/api/$ep") '401'
}

Write-Output ''
Write-Output ("=== RESULT: {0} passed, {1} failed ===" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
