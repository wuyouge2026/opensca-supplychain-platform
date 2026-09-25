# 引擎启用级排查：构造可触发目标 → 开满开关上传扫描 → 按来源统计产出
# 目的：区分「引擎已实现但没产出」（配置/触发问题）与「需要额外接入」（能力缺口）
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$repo = $null; $probe = $here
while ($probe -and -not $repo) {
    foreach ($cand in @($probe, (Join-Path $probe 'opensca'))) {
        if ((Test-Path (Join-Path $cand 'web\src')) -and (Test-Path (Join-Path $cand 'spring-api'))) { $repo = $cand; break }
    }
    if ($repo) { break }
    $probe = Split-Path $probe -Parent
}
$envMap = @{}
Get-Content (Join-Path $repo '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2); $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}
$base = 'http://127.0.0.1:8080'
# 凭据与探针夹具一律写临时目录，不落在仓库内（login.json 含账号口令，绝不允许被误提交）
$work = Join-Path $env:TEMP ('engine-sweep-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$login = Join-Path $work 'login.json'
Set-Content -Path $login -Encoding UTF8 -Value (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress)
$tok = ((& curl.exe -s -X POST "$base/api/auth/login" -H 'Content-Type: application/json' -d "@$login") | ConvertFrom-Json).token
Write-Output ("TOKEN=" + [bool]$tok)

# ---- 1) 构造目标仓库（每类都刻意埋可触发点）----
$t = Join-Path $work 'probe-target'
if (Test-Path $t) { Remove-Item $t -Recurse -Force }
New-Item -ItemType Directory -Force -Path "$t/src", "$t/.github/workflows" | Out-Null
Set-Content -Encoding UTF8 "$t/package-lock.json" -Value '{"name":"engine-probe","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"engine-probe","version":"1.0.0","dependencies":{"axios":"0.21.1","lodash":"4.17.11"}},"node_modules/axios":{"version":"0.21.1","resolved":"https://registry.npmjs.org/axios/-/axios-0.21.1.tgz","integrity":"sha512-x"}},"dependencies":{"axios":{"version":"0.21.1"},"lodash":{"version":"4.17.11"}}}'
Set-Content -Encoding UTF8 "$t/package.json" -Value '{"name":"engine-probe","version":"1.0.0","dependencies":{"lodash":"4.17.11","axios":"0.21.1","log4j-core":"2.14.1"}}'
Set-Content -Encoding UTF8 "$t/Dockerfile" -Value "FROM node:18`nRUN echo setup`nCMD [`"node`", `"server.js`"]"
Set-Content -Encoding UTF8 "$t/nginx.conf" -Value "server {`n  listen 80;`n  location / { proxy_pass http://backend; }`n}"
Set-Content -Encoding UTF8 "$t/src/app.py" -Value @'
# 故意触发：弱哈希、原始 SQL 拼接、不安全解压、硬编码凭据
import hashlib, tarfile, sqlalchemy
def h(x): return hashlib.md5(x).hexdigest()
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
def q(session, name): return session.execute("SELECT * FROM t WHERE n = '%s'" % name)
def un(t): tarfile.open(t).extractall("/tmp")
'@
Set-Content -Encoding UTF8 "$t/.github/workflows/ci.yml" -Value "name: ci`non: [pull_request_target]`njobs:`n  b:`n    runs-on: ubuntu-latest`n    steps:`n      - uses: actions/checkout@v3`n      - run: echo `${{ github.event.pull_request.title }}"
Set-Content -Encoding UTF8 "$t/LICENSE" -Value "Mozilla Public License Version 2.0`nThis Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0."
Set-Content -Encoding UTF8 "$t/README.md" -Value "示例项目 example / TODO 待补文档"
$zip = Join-Path $work 'engine-probe.zip'
Remove-Item $zip -Force -ErrorAction SilentlyContinue
Compress-Archive -Path "$t/*" -DestinationPath $zip -Force
Write-Output ("ZIP=" + (Get-Item $zip).Length + " B")

# ---- 2) 开满开关上传扫描 ----
$flags = 'enableAi=true&enableCnVuln=true&enableMalicious=true&enableSourceRisk=true&enableVersionPolicy=true&enableLicenseCheck=true&enableSecretScan=true&enableProvenanceCheck=true&enableCodeClone=true&enableContainerCheck=true&enableLifecycleCheck=true&enableActivityCheck=true&enableCicdCheck=true'
$url = "$base/api/scans?projectId=50&formats=json,html,cyclonedx&$flags"
$resp = & curl.exe -s -X POST $url -H "Authorization: Bearer $tok" -F "file=@$zip"
Write-Output "CREATE=$resp"
$taskId = ($resp | ConvertFrom-Json).id
Write-Output "TASK_ID=$taskId"
if (-not $taskId) { Write-Output 'CREATE_FAILED'; exit 1 }

# ---- 3) 轮询到终态 ----
$sqlRun = { param($q) $q | docker exec -i opensca-mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -B opensca' 2>$null }
$last = ''
$end = (Get-Date).AddMinutes(12)
while ((Get-Date) -lt $end) {
    $row = & $sqlRun "SELECT CONCAT(status,'|',progress) FROM scan_task WHERE id=$taskId;"
    if ($row -and $row -ne $last) { Write-Output ("[{0}] {1}" -f (Get-Date -Format HH:mm:ss), $row); $last = $row }
    if ($last -match 'COMPLETED|FAILED|CANCELLED') { break }
    Start-Sleep -Seconds 15
}
Write-Output "FINAL=$last"

# ---- 4) 按来源统计产出 ----
Write-Output '=== 本次扫描 findings 来源分布 ==='
& $sqlRun "SELECT CONCAT(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(raw_json,'\$.extra_data.source')),'(none)'),'\t',COUNT(*)) FROM finding WHERE scan_task_id=$taskId GROUP BY 1 ORDER BY COUNT(*) DESC;"
Write-Output '=== summary / detector_status / degradations ==='
& $sqlRun "SELECT LEFT(summary_json, 3000) FROM scan_task WHERE id=$taskId;"
Write-Output '=== error_message ==='
& $sqlRun "SELECT COALESCE(error_message,'(empty)') FROM scan_task WHERE id=$taskId;"
Write-Output 'SWEEP_DONE'

