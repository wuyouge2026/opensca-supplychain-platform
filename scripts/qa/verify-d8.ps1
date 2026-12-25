# D8 收尾：用新 jar 重建镜像 → 重启容器 → 接口复验 → /risks 页面渲染复验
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
Set-Location $repo
Write-Output '=== 重建镜像 + 重启容器 ==='
# deploy/app.jar 不入库；先用最近一次 mvn package 的 target jar 现拷（没有 target 说明还没构建过，先跑 deploy-d8.ps1）
$jar = Join-Path $repo 'spring-api\target\spring-api-0.1.0.jar'
if (-not (Test-Path $jar)) { Write-Output "MISSING_JAR: $jar（先跑 scripts/qa/deploy-d8.ps1 或 mvn package）"; exit 1 }
New-Item -ItemType Directory -Force -Path (Join-Path $repo 'deploy') | Out-Null
Copy-Item $jar (Join-Path $repo 'deploy\app.jar') -Force
docker build -f spring-api/Dockerfile.deploy -t opensca-spring-api:latest . 2>&1 | Select-String -Pattern 'DONE|ERROR' | Select-Object -Last 2
docker compose up -d --force-recreate spring-api 2>&1 | Select-Object -Last 2
$ok = $false; $end = (Get-Date).AddMinutes(3)
while ((Get-Date) -lt $end) {
    try { if ((Invoke-WebRequest 'http://127.0.0.1:8080/api/health' -TimeoutSec 5 -UseBasicParsing).StatusCode -eq 200) { $ok = $true; break } } catch { }
    Start-Sleep -Seconds 6
}
Write-Output "HEALTH_8080=$ok"

Write-Output '=== 接口复验 ==='
Set-Location $here
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') check_d8.py 2>&1 | Select-Object -Last 6

Write-Output '=== /risks 页面渲染（headless） ==='
$exe = @("C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
         "C:\Program Files\Microsoft\Edge\Application\msedge.exe",
         "C:\Program Files\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { Write-Output 'SKIP 无 headless 浏览器'; exit 0 }
$envMap = @{}
Get-Content (Join-Path $repo '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2); $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}
$loginFile = Join-Path $env:TEMP ('d8-login-' + [Guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
Set-Content -Path $loginFile -Encoding UTF8 -Value (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress)
$token = ((& curl.exe -s -X POST 'http://127.0.0.1:8080/api/auth/login' -H 'Content-Type: application/json' -d "@$loginFile") | ConvertFrom-Json).token
$shimPath = Join-Path $repo 'web\dist\__d8check.html'
Set-Content -Path $shimPath -Encoding UTF8 -Value ("<!DOCTYPE html><html lang='zh'><head><meta charset='utf-8'></head><body><script>localStorage.setItem('token','" + $token + "');location.replace('/risks');</script></body></html>")
$dom = Join-Path $here 'risks-dom.html'
$prof = Join-Path $env:TEMP ("d8-" + [Guid]::NewGuid().ToString('N').Substring(0, 6))
Start-Process -FilePath $exe -ArgumentList @('--headless=new','--disable-gpu','--no-sandbox','--no-first-run',"--user-data-dir=$prof",'--virtual-time-budget=20000','--dump-dom','http://127.0.0.1/__d8check.html') -Wait -NoNewWindow -RedirectStandardOutput $dom | Out-Null
$html = Get-Content $dom -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
Remove-Item $shimPath -Force -ErrorAction SilentlyContinue
Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
$rows = ([regex]::Matches($html, '<tr')).Count
$hasPager = $html -match '每页条数'
$hasTotal = $html -match '1\s*-\s*50\s*/\s*52' -or $html -match '/\s*52'
Write-Output ("DOM 字节={0} 表格行数={1} 含分页控件={2} 含总数文案={3}" -f $html.Length, $rows, $hasPager, $hasTotal)
Write-Output ("{0} /risks 服务端分页渲染" -f $(if ($hasPager -and $rows -le 60) { '[PASS]' } else { '[FAIL]' }))
Write-Output 'D8_FINAL_DONE'

