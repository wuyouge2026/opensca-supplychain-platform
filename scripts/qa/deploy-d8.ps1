# D8 前端服务端分页：单测 → 构建 → 后端打包/镜像/容器 → 复验（接口 + 页面渲染）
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
Write-Output "[d8] repo=$repo"

Write-Output '=== 1. 前端单测 ==='
Set-Location (Join-Path $repo 'web')
npm test 2>&1 | Select-String -Pattern 'Test Files|Tests  |FAIL' | Select-Object -First 6

Write-Output '=== 2. 前端构建 ==='
npm run build 2>&1 | Select-String -Pattern 'built in|error|ERROR' | Select-Object -First 4

Write-Output '=== 3. 后端打包 + 镜像 + 容器 ==='
Set-Location (Join-Path $repo 'spring-api')
& mvn -o -q -DskipTests package 2>&1 | Select-Object -Last 3
Write-Output "PACKAGE_EXIT=$LASTEXITCODE"
Set-Location $repo
# deploy/app.jar 不入库（.gitignore）：Dockerfile.deploy 以仓库根为 context 时 COPY deploy/app.jar，构建前从本次 target 现拷
Copy-Item (Join-Path $repo 'spring-api\target\spring-api-0.1.0.jar') (Join-Path $repo 'deploy\app.jar') -Force
docker build -f spring-api/Dockerfile.deploy -t opensca-spring-api:latest . 2>&1 | Select-String -Pattern 'DONE|ERROR' | Select-Object -Last 3
docker compose up -d --force-recreate spring-api 2>&1 | Select-Object -Last 2

$ok = $false; $end = (Get-Date).AddMinutes(3)
while ((Get-Date) -lt $end) {
    try { if ((Invoke-WebRequest 'http://127.0.0.1:8080/api/health' -TimeoutSec 5 -UseBasicParsing).StatusCode -eq 200) { $ok = $true; break } } catch { }
    Start-Sleep -Seconds 6
}
Write-Output "HEALTH_8080=$ok"

Write-Output '=== 4. 接口复验（统计 + 分页） ==='
Set-Location $here
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') check_d8.py 2>&1 | Select-Object -Last 8
Write-Output 'D8_DONE'
