# 用法: pwsh with-env.ps1 <python脚本> [参数...]
# 作用: 从仓库 .env 解析凭据到进程环境变量（不打印任何密文），再执行目标脚本。
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Argv)

$ErrorActionPreference = "Stop"
$repoRoot = $null
$probe = $PSScriptRoot
while ($probe -and -not $repoRoot) {
    foreach ($cand in @($probe, (Join-Path $probe 'opensca'))) {
        if ((Test-Path (Join-Path $cand 'web\src')) -and (Test-Path (Join-Path $cand 'spring-api'))) { $repoRoot = $cand; break }
    }
    if ($repoRoot) { break }
    $probe = Split-Path $probe -Parent
}
if (-not $repoRoot) { $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path }
$envFile = Join-Path $repoRoot ".env"
if (Test-Path $envFile) {
    Get-Content $envFile | ForEach-Object {
        if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
            $k = $matches[1]; $v = $matches[2].Trim().Trim('"').Trim("'")
            if (-not [string]::IsNullOrWhiteSpace($v)) {
                [System.Environment]::SetEnvironmentVariable($k, $v, "Process")
            }
        }
    }
}
if (-not $env:OPENSCA_ADMIN_USERNAME) { $env:OPENSCA_ADMIN_USERNAME = "admin" }
if (-not $env:OPENSCA_ADMIN_PASSWORD) { $env:OPENSCA_ADMIN_PASSWORD = "admin123" }
Write-Host ("[env] user={0} pwdLen={1} fromEnvFile={2}" -f $env:OPENSCA_ADMIN_USERNAME, $env:OPENSCA_ADMIN_PASSWORD.Length, (Test-Path $envFile))

$py = "C:\Users\changyuchao01\AppData\Local\.qax-fabric\toolchains\python\3.11.9\python.exe"
$script = $Argv[0]
$rest = @()
if ($Argv.Length -gt 1) { $rest = $Argv[1..($Argv.Length - 1)] }
& $py (Join-Path $PSScriptRoot $script) @rest
exit $LASTEXITCODE



