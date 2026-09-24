# 重建 jar → 重启 8090 → 复验修复（D1/D2/D3/D6/D7/D8）
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$repo = (Get-Item (Join-Path $here '..\..\..\..\..\opensca' -ErrorAction SilentlyContinue)).FullName
if (-not $repo) {
    $probe = $here
    while ($probe -and -not $repo) {
        foreach ($cand in @($probe, (Join-Path $probe 'opensca'))) {
            if ((Test-Path (Join-Path $cand 'web\src')) -and (Test-Path (Join-Path $cand 'spring-api'))) { $repo = $cand; break }
        }
        if ($repo) { break }
        $probe = Split-Path $probe -Parent
    }
}
Write-Output "[reverify] repo=$repo"

Set-Location (Join-Path $repo 'spring-api')
# 先停掉占用 8090 的旧实例：Windows 下运行中的 java 会锁定 target/*.jar，导致 repackage 失败
$conn = Get-NetTCPConnection -LocalPort 8090 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($conn) { Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 4; Write-Output "killed pid=$($conn.OwningProcess)" }

Write-Output '=== 重新打包 ==='
& mvn -o -q -DskipTests package 2>&1 | Select-Object -Last 4
Write-Output "PACKAGE_EXIT=$LASTEXITCODE"

# 复用同一套环境变量
$envMap = @{}
Get-Content (Join-Path $repo '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2)
    $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}
$env:SERVER_PORT = '8090'
$env:SPRING_DATASOURCE_URL = 'jdbc:mysql://127.0.0.1:3307/opensca?useUnicode=true&characterEncoding=utf8&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=Asia/Shanghai'
$env:SPRING_DATASOURCE_USERNAME = $envMap['MYSQL_USER']
$env:SPRING_DATASOURCE_PASSWORD = $envMap['MYSQL_PASSWORD']
$env:SPRING_REDIS_HOST = '127.0.0.1'
$env:MINIO_ENDPOINT = 'http://127.0.0.1:9000'
$env:MINIO_ACCESS_KEY = $envMap['MINIO_ROOT_USER']
$env:MINIO_SECRET_KEY = $envMap['MINIO_ROOT_PASSWORD']
$env:OPENSCA_JWT_SECRET = $envMap['OPENSCA_JWT_SECRET']
$env:OPENSCA_INTERNAL_TOKEN = $envMap['OPENSCA_INTERNAL_TOKEN']
$env:OPENSCA_ADMIN_USERNAME = $envMap['OPENSCA_ADMIN_USERNAME']
$env:OPENSCA_ADMIN_PASSWORD = $envMap['OPENSCA_ADMIN_PASSWORD']
$env:SCANNER_BASE_URL = 'http://127.0.0.1:8000/api/internal/scanner'
$env:SCANNER_BUSINESS_URL = 'http://127.0.0.1:8000/api'
$env:OPENSCA_SCAN_REAPER_INITIAL_DELAY_MS = '15000'
$env:OPENSCA_SCAN_REAPER_INTERVAL_MS = '60000'

$log = Join-Path $here 'spring-8090.log'
Start-Process -FilePath 'java' -ArgumentList '-jar', 'target/spring-api-0.1.0.jar' `
  -RedirectStandardOutput $log -RedirectStandardError (Join-Path $here 'spring-8090.err') -WindowStyle Hidden
Write-Output '=== 等待 8090 就绪 ==='
$ok = $false
$end = (Get-Date).AddMinutes(3)
while ((Get-Date) -lt $end) {
    try { if ((Invoke-WebRequest 'http://127.0.0.1:8090/api/health' -TimeoutSec 5 -UseBasicParsing).StatusCode -eq 200) { $ok = $true; break } } catch { }
    Start-Sleep -Seconds 6
}
Write-Output "HEALTH=$ok"

Write-Output '=== 复验（D1/D2/D3/D4/D6/D7/D8） ==='
$env:SPRING_BASE = 'http://127.0.0.1:8090'
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') verify_fixes.py 2>&1 | Select-Object -First 20
Write-Output 'REVERIFY_DONE'
