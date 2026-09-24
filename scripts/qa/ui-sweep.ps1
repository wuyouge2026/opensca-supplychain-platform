# UI 多页渲染巡检（headless Chromium）
#
# 为什么：HTTP 200 / 构建成功都不能证明页面真的渲染。本脚本对每个路由做：
#   1) DOM 体积下限（证明 SPA 真的挂载，非白屏）
#   2) 控制台脚本错误（Uncaught/TypeError/ReferenceError/ChunkLoadError...）
#   3) 运行时错误文案（Application error / Something went wrong / Cannot read）
#   4) 图表页 canvas 节点数（证明 ECharts 真的画出来了）
#
# 用法: pwsh -NoProfile -File scripts-local/ui-sweep.ps1 [-BaseUrl http://127.0.0.1]
# 产物: ui-sweep-results.json（与脚本同目录）
param(
    [string]$BaseUrl = "http://127.0.0.1"
)
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$repoRoot = $null
$probe = $here
while ($probe -and -not $repoRoot) {
    if ((Test-Path (Join-Path $probe 'web\src')) -and (Test-Path (Join-Path $probe 'spring-api'))) { $repoRoot = $probe }
    $probe = Split-Path $probe -Parent
}
if (-not $repoRoot) { Write-Output '[FAIL] 未找到仓库根（含 web\src 与 spring-api）'; exit 1 }
$opensca = $repoRoot
Write-Output ("[ui] repoRoot={0}" -f $repoRoot)
$distDir = Join-Path $opensca "web\dist"
$shimPath = Join-Path $distDir "__uisweep.html"
$work = Join-Path $env:TEMP ("ui-sweep-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work -Force | Out-Null

$candidates = @(
    "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Google\Chrome\Application\chrome.exe",
    "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
)
$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { Write-Output "[SKIP] 未找到 Edge/Chrome"; exit 0 }
Write-Output ("=== UI 巡检 ({0}) base={1} ===" -f (Split-Path $exe -Leaf), $BaseUrl)

# 路由清单：路径 | 说明 | 期望 canvas>0
$routes = @(
    @{ p = "/login"; d = "登录页"; c = $false },
    @{ p = "/"; d = "总览 Dashboard"; c = $true },
    @{ p = "/projects"; d = "项目中心"; c = $false },
    @{ p = "/projects/1"; d = "项目详情"; c = $false },
    @{ p = "/scans"; d = "扫描发起"; c = $false },
    @{ p = "/scans/history"; d = "扫描历史"; c = $false },
    @{ p = "/scans/52"; d = "扫描详情"; c = $false },
    @{ p = "/scans/52/result"; d = "扫描结果"; c = $true },
    @{ p = "/assets"; d = "资产中心"; c = $false },
    @{ p = "/suppliers"; d = "供应商中心"; c = $false },
    @{ p = "/sbom"; d = "SBOM 中心"; c = $false },
    @{ p = "/risks"; d = "风险中心"; c = $false },
    @{ p = "/risks/1275"; d = "风险详情"; c = $false },
    @{ p = "/topology"; d = "供应链拓扑"; c = $true },
    @{ p = "/license-policy"; d = "许可证策略"; c = $false },
    @{ p = "/reviews"; d = "复核中心"; c = $false },
    @{ p = "/retests"; d = "复测中心"; c = $false },
    @{ p = "/remediation-drafts"; d = "修复草稿"; c = $false },
    @{ p = "/reports"; d = "报告中心"; c = $false },
    @{ p = "/reports/1/preview"; d = "报告预览"; c = $false },
    @{ p = "/evidence"; d = "证据中心"; c = $false },
    @{ p = "/compliance"; d = "合规中心"; c = $false },
    @{ p = "/audit"; d = "审计日志"; c = $false },
    @{ p = "/binary"; d = "二进制分析"; c = $false },
    @{ p = "/enterprise"; d = "企业驾驶舱"; c = $true },
    @{ p = "/tools"; d = "工具清单"; c = $false },
    @{ p = "/checklist"; d = "检查表模板"; c = $false },
    @{ p = "/checklist/assessments"; d = "检查表评估"; c = $false }
)

# 取会话令牌（凭据来自 .env，不打印）
$envMap = @{}
Get-Content (Join-Path $opensca '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2)
    $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}
$loginFile = Join-Path $work 'login.json'
[System.IO.File]::WriteAllText($loginFile, (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress))
$token = ''
try { $token = ((& curl.exe -s -X POST ($BaseUrl + '/api/auth/login') -H 'Content-Type: application/json' -d "@$loginFile") | ConvertFrom-Json).token } catch { $token = '' }
if (-not $token) { Write-Output "[FAIL] 无法获取会话令牌，巡检中止"; exit 1 }

$results = @()
$pass = 0; $fail = 0
try {
    foreach ($r in $routes) {
        $shim = @"
<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><title>ui-sweep</title></head>
<body><script>
localStorage.setItem('token', '$token');
location.replace('$($r.p)');
</script></body></html>
"@
        [System.IO.File]::WriteAllText($shimPath, $shim, (New-Object System.Text.UTF8Encoding($false)))
        $dom = Join-Path $work ("dom-" + [Guid]::NewGuid().ToString('N').Substring(0, 6) + ".html")
        $log = Join-Path $work ("c-" + [Guid]::NewGuid().ToString('N').Substring(0, 6) + ".log")
        $prof = Join-Path $work ("p-" + [Guid]::NewGuid().ToString('N').Substring(0, 6))
        $argl = @('--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run', '--no-default-browser-check',
            "--user-data-dir=$prof", '--virtual-time-budget=15000', '--dump-dom',
            '--enable-logging=stderr', '--v=1', ($BaseUrl + '/__uisweep.html'))
        Start-Process -FilePath $exe -ArgumentList $argl -Wait -NoNewWindow -RedirectStandardOutput $dom -RedirectStandardError $log | Out-Null
        $html = Get-Content $dom -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if (-not $html) { $html = '' }
        $body = [regex]::Replace($html, '<script[\s\S]*?</script>', ' ')
        $text = [regex]::Replace($body, '<[^>]+>', ' ')
        $text = [regex]::Replace($text, '\s+', ' ').Trim()
        $domLen = $html.Length
        $canvas = ([regex]::Matches($html, '<canvas')).Count
        $svg = ([regex]::Matches($html, '<svg')).Count        # ECharts 实例标记：canvas/svg 渲染器都适用（_echarts_instance_ / data-zr-dom-id）
        $echarts = ([regex]::Matches($html, '_echarts_instance_|data-zr-dom-id')).Count
        $errLines = @()
        if (Test-Path $log) {
            $errLines = @(Get-Content $log -Encoding UTF8 | Select-String -Pattern 'CONSOLE' |
                Select-String -Pattern 'Uncaught|TypeError|ReferenceError|SyntaxError|ChunkLoadError|Failed to fetch dynamically|Cannot read')
        }
        $runtimeErr = @('Application error', 'Something went wrong', 'Cannot read propert', 'is not a function') |
            Where-Object { $text -like "*$_*" }
        $hasChart = ($canvas -gt 0) -or ($echarts -gt 0)
        $ok = ($domLen -ge 3000) -and ($errLines.Count -eq 0) -and ($runtimeErr.Count -eq 0) -and ((-not $r.c) -or $hasChart)
        if ($ok) { $pass++ } else { $fail++ }
        $snippet = $text.Substring(0, [Math]::Min(120, $text.Length))
        $results += [pscustomobject]@{
            path = $r.p; desc = $r.d; domBytes = $domLen; canvas = $canvas; svg = $svg; echarts = $echarts
            consoleErrors = $errLines.Count; runtimeErrorText = ($runtimeErr -join ';')
            verdict = if ($ok) { 'PASS' } else { 'FAIL' }; textHead = $snippet
            firstError = if ($errLines.Count -gt 0) { $errLines[0].Line.Trim().Substring(0, [Math]::Min(200, $errLines[0].Line.Trim().Length)) } else { '' }
        }
        $tag = if ($ok) { '[PASS]' } else { '[FAIL]' }
        Write-Output ("{0} {1,-30} {2,-12} dom={3,6} canvas={4,-3} svg={5,-3} echarts={6,-3} err={7}" -f $tag, $r.p, $r.d, $domLen, $canvas, $svg, $echarts, $errLines.Count)
        if (-not $ok) {
            Write-Output ("       runtimeErrorText={0}" -f ($runtimeErr -join ';'))
            if ($errLines.Count -gt 0) { Write-Output ("       " + $errLines[0].Line.Trim().Substring(0, [Math]::Min(200, $errLines[0].Line.Trim().Length))) }
            Write-Output ("       text: " + $snippet)
        }
        Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item $dom, $log -Force -ErrorAction SilentlyContinue
    }
} finally {
    Remove-Item $shimPath -Force -ErrorAction SilentlyContinue
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
$results | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $here 'ui-sweep-results.json')
Write-Output ("=== UI 巡检小结: PASS={0} FAIL={1} 共 {2} 个路由 ===" -f $pass, $fail, $routes.Count)
exit $(if ($fail -gt 0) { 1 } else { 0 })


