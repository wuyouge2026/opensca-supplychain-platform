# UI render check (headless Chromium engine).
#
# Why: HTTP 200 and "build succeeded" do NOT prove the UI actually renders.
# App.jsx once missed `useEffect` in its import list - the build passed, component tests
# passed, but the browser threw an uncaught error and the page stayed blank. This script
# guards that class of regression.
#
# Two kinds of checks:
#   1) public pages   : loaded directly (/ and /login)
#   2) authed page    : a same-origin shim page injects the token into localStorage and
#                       redirects to the target, so protected pages really render.
#                       The shim is deleted right after the check.
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-render-check.ps1
# Exit code: 0 = all passed, 1 = failure

param(
    [string]$BaseUrl = "http://127.0.0.1",
    [string]$AuthedPath = "/ai-config",
    [string]$AuthedExpect = "API Key",
    [string]$AuthedPath2 = "/ai-config?tab=1",
    [string]$AuthedExpect2 = "sha256"
)
$ErrorActionPreference = 'Continue'
$candidates = @(
    "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Google\Chrome\Application\chrome.exe",
    "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
)
$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { Write-Output "  [SKIP] no Edge/Chrome found, cannot run render check"; exit 0 }
Write-Output ("=== render check with {0} ===" -f (Split-Path $exe -Leaf))

$scriptsDir = $PSScriptRoot
$root = Split-Path $scriptsDir -Parent
$distDir = Join-Path $root 'web\dist'
$shimPath = Join-Path $distDir '__rendercheck.html'
$work = Join-Path $env:TEMP ("ui-render-check-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work -Force | Out-Null

$script:pass = 0
$script:fail = 0

function Invoke-Render([string]$url, [string]$needle, [string]$desc, [int]$minDomBytes = 1500, [switch]$Raw) {
    $dom = Join-Path $work ("dom-" + [Guid]::NewGuid().ToString('N').Substring(0, 6) + ".html")
    $log = Join-Path $work ("console-" + [Guid]::NewGuid().ToString('N').Substring(0, 6) + ".log")
    $prof = Join-Path $work ("profile-" + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    $argl = @('--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run', '--no-default-browser-check',
        "--user-data-dir=$prof", '--virtual-time-budget=15000', '--dump-dom',
        '--enable-logging=stderr', '--v=1', $url)
    Start-Process -FilePath $exe -ArgumentList $argl -Wait -NoNewWindow -RedirectStandardOutput $dom -RedirectStandardError $log | Out-Null

    $html = Get-Content $dom -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    $text = [regex]::Replace($html, '<script[\s\S]*?</script>', '')
    $text = [regex]::Replace($text, '<[^>]+>', ' ')
    $text = [regex]::Replace($text, '\s+', ' ').Trim()
    $domLen = 0; if ($html) { $domLen = $html.Length }
    $errLines = @()
    if (Test-Path $log) {
        $errLines = Get-Content $log -Encoding UTF8 | Select-String -Pattern 'CONSOLE' |
            Select-String -Pattern 'Refused|SyntaxError|Uncaught|ReferenceError|TypeError|Failed to load'
    }
    $haystack = if ($Raw) { $html } else { $text }
    $rendered = ($domLen -ge $minDomBytes) -and ($haystack -like "*$needle*")
    $clean = ($errLines | Measure-Object).Count -eq 0
    if ($rendered -and $clean) {
        $script:pass++
        Write-Output ("  [PASS] {0}: DOM {1} bytes, keyword '{2}' found, no script errors" -f $desc, $domLen, $needle)
    } else {
        $script:fail++
        Write-Output ("  [FAIL] {0}: domBytes={1} keywordFound={2} clean={3}" -f $desc, $domLen, ($haystack -like "*$needle*"), $clean)
        foreach ($e in ($errLines | Select-Object -First 3)) { Write-Output ('         ' + $e.Line.Trim()) }
        Write-Output ('         text: ' + $text.Substring(0, [Math]::Min(220, $text.Length)))
    }
    Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $dom, $log -Force -ErrorAction SilentlyContinue
}

Write-Output '--- public pages ---'
Invoke-Render ($BaseUrl + '/') 'OpenSCA' 'anonymous root -> login page' 1500
Invoke-Render ($BaseUrl + '/login') 'OpenSCA' 'login page' 1500

Write-Output '--- protected page (with injected session) ---'
# 登录取令牌（凭据来自 .env，不打印）
$envMap = @{}
Get-Content (Join-Path $root '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2)
    $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}
$loginFile = Join-Path $work 'login.json'
[System.IO.File]::WriteAllText($loginFile, (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress))
$token = ''
try {
    $token = ((& curl.exe -s -X POST ($BaseUrl + '/api/auth/login') -H 'Content-Type: application/json' -d "@$loginFile") | ConvertFrom-Json).token
} catch { $token = '' }

if (-not $token) {
    $script:fail++
    Write-Output '  [FAIL] could not obtain a session token; skipped protected page check'
} else {
    # 同源 shim：注入令牌后跳转到受保护页面（检查结束立即删除）
    $shim = @"
<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><title>render check</title></head>
<body><script>
localStorage.setItem('token', '$token');
location.replace('$AuthedPath');
</script></body></html>
"@
    [System.IO.File]::WriteAllText($shimPath, $shim, (New-Object System.Text.UTF8Encoding($false)))
    try {
        Invoke-Render ($BaseUrl + '/__rendercheck.html') $AuthedExpect ("authenticated page " + $AuthedPath) 3000
        # 第二个受保护页面：模型管理标签页（?tab=1 深链），需重写 shim 的目标地址
        [System.IO.File]::WriteAllText($shimPath, $shim.Replace("'$AuthedPath'", "'$AuthedPath2'"), (New-Object System.Text.UTF8Encoding($false)))
        Invoke-Render ($BaseUrl + '/__rendercheck.html') $AuthedExpect2 ("authenticated page " + $AuthedPath2) 3000
        # AI Copilot 浮层入口（挂在全局布局，应出现在任意受保护页面）
        Invoke-Render ($BaseUrl + '/__rendercheck.html') 'copilot-open' 'AI copilot entry on authed page' 3000 -Raw
    } finally {
        Remove-Item $shimPath -Force -ErrorAction SilentlyContinue
        Remove-Item $loginFile -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $shimPath) { Write-Output '  [FAIL] shim page was not removed' ; $script:fail++ }
    else { Write-Output '  [PASS] shim page removed (no token left in web root)' ; $script:pass++ }
}

Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Output ("=== result: {0} passed, {1} failed ===" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 } else { exit 0 }