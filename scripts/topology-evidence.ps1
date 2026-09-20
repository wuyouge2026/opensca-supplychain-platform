# T5 证据：供应链拓扑页 + 拓扑附录（真实容器截图留证）
#
# 为什么需要这个脚本：vitest/单测证明的是"组件逻辑对"，HTTP 200 证明的是"接口活着"，
# 两者都不证明"页面上真的有图、附录里真的有关键路径"。本脚本用无头 Chromium 打开
# 真实部署（web 容器里的 dist）并把截图与关键字断言一起落进 artifacts/。
#
# 用法：pwsh -NoProfile -File scripts/topology-evidence.ps1
# 退出码：0 = 全部通过，1 = 有失败
param(
    [string]$BaseUrl = "http://127.0.0.1"
)
$ErrorActionPreference = 'Continue'
$candidates = @(
    "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Google\Chrome\Application\chrome.exe",
    "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
)
$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { Write-Output "[SKIP] 未找到 Edge/Chrome，无法截图留证"; exit 0 }

$root = Split-Path $PSScriptRoot -Parent
$distDir = Join-Path $root 'web\dist'
$artDir = Join-Path $root 'artifacts\topology-evidence'
New-Item -ItemType Directory -Path $artDir -Force | Out-Null
$shimPath = Join-Path $distDir '__evidence.html'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:fail = 0

function Shot([string]$url, [string]$outFile, [int]$w, [int]$h) {
    $prof = Join-Path $env:TEMP ("shot-" + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    $args = @('--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run',
        '--hide-scrollbars', '--force-device-scale-factor=1',
        "--user-data-dir=$prof", "--window-size=$w,$h",
        '--virtual-time-budget=25000', "--screenshot=$outFile", $url)
    Start-Process -FilePath $exe -ArgumentList $args -Wait -NoNewWindow | Out-Null
    Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $outFile) {
        Write-Output ("  [OK]   {0} ({1:N0} bytes)" -f (Split-Path $outFile -Leaf), (Get-Item $outFile).Length)
        return $true
    }
    Write-Output ("  [FAIL] 截图未生成: {0}" -f $outFile)
    $script:fail++
    return $false
}

function DumpDom([string]$url, [string]$outFile) {
    $prof = Join-Path $env:TEMP ("dom-" + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    $args = @('--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run',
        "--user-data-dir=$prof", '--window-size=1600,1200',
        '--virtual-time-budget=25000', '--dump-dom', $url)
    Start-Process -FilePath $exe -ArgumentList $args -Wait -NoNewWindow -RedirectStandardOutput $outFile | Out-Null
    Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
    $html = Get-Content $outFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    $text = [regex]::Replace($html, '<script[\s\S]*?</script>', '')
    $text = [regex]::Replace($text, '<[^>]+>', ' ')
    return [regex]::Replace($text, '\s+', ' ').Trim()
}

Write-Output ("=== T5 拓扑证据采集（{0}）===" -f (Split-Path $exe -Leaf))

# ── 1. 登录取令牌（凭据来自 .env，绝不打印） ─────────────────────
$envMap = @{}
Get-Content (Join-Path $root '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2)
    $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}
$loginFile = Join-Path $env:TEMP ("login-" + [Guid]::NewGuid().ToString('N').Substring(0, 6) + ".json")
[IO.File]::WriteAllText($loginFile, (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress))
try {
    $login = (& curl.exe -s -X POST ($BaseUrl + '/api/auth/login') -H 'Content-Type: application/json' -d "@$loginFile") | ConvertFrom-Json
} finally {
    Remove-Item $loginFile -Force -ErrorAction SilentlyContinue
}
$token = $login.token
if (-not $token) { Write-Output '  [FAIL] 未取得会话令牌，无法采证'; exit 1 }
Write-Output '  [OK]   管理员会话已建立'
$headers = @{ Authorization = "Bearer $token" }

# ── 2. 找一个「有图数据」的项目并深链过去 ───────────────────────
# 不能依赖"列表第一个项目"：那大概率没扫过，只能证明空态（虽然空态本身也要验，
# 但"有图"的证据必须指向真有节点/边的项目）。
$projects = Invoke-RestMethod -Uri ($BaseUrl + '/api/projects') -Headers $headers
$target = $null
$fallback = $null
foreach ($p in $projects) {
    if (-not $fallback) { $fallback = $p }
    try {
        $g = Invoke-RestMethod -Uri ($BaseUrl + "/api/projects/$($p.id)/supply-chain-graph") -Headers $headers
        if ($g.nodes.Count -gt 0) { $target = $p; break }
    } catch { }
}
$hasData = $false
if ($target) { $hasData = $true } else { $target = $fallback }
if (-not $target) { Write-Output '  [FAIL] 没有任何项目可采证'; exit 1 }
Write-Output ("  [OK]   取证项目 id={0}（{1}）" -f $target.id, $(if ($hasData) { '有图数据' } else { '无图数据 → 本次采的是空态证据' }))

# ── 3. 拓扑页：同源 shim 注入令牌后跳转（采证结束删除） ─────────
$shim = @"
<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><title>evidence</title></head>
<body><script>localStorage.setItem('token', '$token');location.replace('/topology?project=$($target.id)');</script></body></html>
"@
[IO.File]::WriteAllText($shimPath, $shim, (New-Object System.Text.UTF8Encoding($false)))
try {
    $pageShot = Join-Path $artDir ("supply-chain-topology-page-$stamp.png")
    Shot ($BaseUrl + '/__evidence.html') $pageShot 1920 1180 | Out-Null
    $domFile = Join-Path $artDir ("supply-chain-topology-page-$stamp.html.txt")
    $text = DumpDom ($BaseUrl + '/__evidence.html') $domFile
    foreach ($needle in @('供应链拓扑', '依赖图', '导出拓扑附录')) {
        if ($text -like "*$needle*") { Write-Output "  [OK]   页面含「$needle」" }
        else { Write-Output "  [FAIL] 页面缺「$needle」"; $script:fail++ }
    }
    if ($hasData) {
        foreach ($needle in @('关键路径', 'Top 风险节点', "节点 $($g.nodes.Count)")) {
            if ($text -like "*$needle*") { Write-Output "  [OK]   页面含「$needle」" }
            else { Write-Output "  [FAIL] 页面缺「$needle」"; $script:fail++ }
        }
    } else {
        # 空态也是必须验的：不能画成"很干净"，必须写明原因
        if ($text -like '*还没有依赖拓扑数据*') { Write-Output '  [OK]   空态写明原因（未画成孤立节点）' }
        else { Write-Output '  [FAIL] 空态未写明原因'; $script:fail++ }
    }
} finally {
    Remove-Item $shimPath -Force -ErrorAction SilentlyContinue
    if (Test-Path $shimPath) { Write-Output '  [FAIL] shim 未删除（web 根目录残留令牌）'; $script:fail++ }
    else { Write-Output '  [OK]   shim 已删除（未在 web 根目录残留令牌）' }
}

# ── 4. 附录：真实接口导出 + 本地渲染截图 ───────────────────────
$appendix = Join-Path $artDir ("supply-chain-topology-appendix-$stamp.html")
try {
    Invoke-WebRequest -Uri ($BaseUrl + "/api/projects/$($target.id)/supply-chain-graph/appendix") -Headers $headers -OutFile $appendix
    $raw = [IO.File]::ReadAllText($appendix)
    Write-Output ("  [OK]   附录已导出（{0:N0} 字节）" -f $raw.Length)
    foreach ($needle in @('关键路径', 'Top 风险节点', '依赖边明细', '节点清单', '生成人')) {
        if ($raw.Contains($needle)) { Write-Output "  [OK]   附录含「$needle」" }
        else { Write-Output "  [FAIL] 附录缺「$needle」"; $script:fail++ }
    }
    $appShot = Join-Path $artDir ("supply-chain-topology-appendix-$stamp.png")
    Shot ([uri]::new($appendix).AbsoluteUri) $appShot 1600 1180 | Out-Null
} catch {
    Write-Output ("  [FAIL] 附录导出失败：{0}" -f $_.Exception.Message)
    $script:fail++
}

# ── 4. 采证清单 ────────────────────────────────────────────────
$sha = (& git -C $root rev-parse --short HEAD)
$manifest = Join-Path $artDir 'MANIFEST.md'
$body = @"
# 供应链拓扑 T5 证据清单

- 采集时间：$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
- 代码版本：``$sha``
- 采集对象：真实部署（web 容器 / nginx 提供 web/dist；spring-api 容器提供 /api）
- 采集方式：无头 Chromium 截图 + 关键字断言（``scripts/topology-evidence.ps1``）

| 文件 | 证明了什么 |
|---|---|
| ``supply-chain-topology-page-$stamp.png`` | 拓扑页真的渲染出依赖图（不是白屏）、统计、关键路径文案、Top 节点表（取证项目 id=$($target.id)） |
| ``supply-chain-topology-page-$stamp.html.txt`` | 页面 DOM 文本，用于机器可查的"页面含关键路径/Top 节点/导出按钮" |
| ``supply-chain-topology-appendix-$stamp.html`` | 管理员从真实接口导出的附录原文（关键路径 + Top 风险节点 + 边明细 + 节点清单） |
| ``supply-chain-topology-appendix-$stamp.png`` | 附录在浏览器里的实际样子 |

> 说明：截图里的"有图/有数"来自取证脚本按接口探测到的**第一个有节点数据的项目**；
> 若库内图数据被清理，脚本会改采空态证据（应看到 notice 原文，而不是一张假图）。
"@
[IO.File]::WriteAllText($manifest, $body, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "  [OK]   清单已写入 artifacts/topology-evidence/MANIFEST.md"

Write-Output ("=== 结果：{0} ===" -f $(if ($script:fail -eq 0) { '全部通过' } else { "$script:fail 项失败" }))
if ($script:fail -gt 0) { exit 1 } else { exit 0 }