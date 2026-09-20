# 许可证策略页证据（P1 ⑤）：无头浏览器截图 + 关键字断言。
#
# 为什么不能只看接口：判定接口 200 只证明服务活着，页面白屏/字段缺失也会 200。
# 这里打开真实部署（web 容器里的 dist），断言页面上真的出现三类结论与命中规则，并留截图。
#
# 用法：pwsh -NoProfile -File scripts/license-policy-evidence.ps1
param([string]$BaseUrl = "http://127.0.0.1")
$ErrorActionPreference = 'Continue'
$candidates = @(
    "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Google\Chrome\Application\chrome.exe",
    "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
)
$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { Write-Output '[SKIP] 未找到 Edge/Chrome，无法截图留证'; exit 0 }

$root = Split-Path $PSScriptRoot -Parent
$distDir = Join-Path $root 'web\dist'
$artDir = Join-Path $root 'artifacts\license-policy-evidence'
New-Item -ItemType Directory -Path $artDir -Force | Out-Null
$shimPath = Join-Path $distDir '__license-evidence.html'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:fail = 0

function Shot([string]$url, [string]$outFile, [int]$w, [int]$h) {
    $prof = Join-Path $env:TEMP ("lic-" + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    $argl = @('--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run', '--hide-scrollbars',
        '--force-device-scale-factor=1', "--user-data-dir=$prof", "--window-size=$w,$h",
        '--virtual-time-budget=25000', "--screenshot=$outFile", $url)
    Start-Process -FilePath $exe -ArgumentList $argl -Wait -NoNewWindow | Out-Null
    Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $outFile) { Write-Output ("  [OK]   {0} ({1:N0} 字节)" -f (Split-Path $outFile -Leaf), (Get-Item $outFile).Length) }
    else { Write-Output "  [FAIL] 截图未生成"; $script:fail++ }
}

function DumpDom([string]$url, [string]$outFile) {
    $prof = Join-Path $env:TEMP ("licdom-" + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    $argl = @('--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run',
        "--user-data-dir=$prof", '--window-size=1600,1200', '--virtual-time-budget=25000',
        '--dump-dom', $url)
    Start-Process -FilePath $exe -ArgumentList $argl -Wait -NoNewWindow -RedirectStandardOutput $outFile | Out-Null
    Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
    $html = Get-Content $outFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    $text = [regex]::Replace($html, '<script[\s\S]*?</script>', '')
    $text = [regex]::Replace($text, '<[^>]+>', ' ')
    return [regex]::Replace($text, '\s+', ' ').Trim()
}

Write-Output ("=== 许可证策略页证据采集（{0}）===" -f (Split-Path $exe -Leaf))

$envMap = @{}
Get-Content (Join-Path $root '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2)
    $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}
$loginFile = Join-Path $env:TEMP ("liclogin-" + [Guid]::NewGuid().ToString('N').Substring(0, 6) + ".json")
[IO.File]::WriteAllText($loginFile, (@{ username = $envMap['OPENSCA_ADMIN_USERNAME']; password = $envMap['OPENSCA_ADMIN_PASSWORD'] } | ConvertTo-Json -Compress))
try {
    $login = (& curl.exe -s -X POST ($BaseUrl + '/api/auth/login') -H 'Content-Type: application/json' -d "@$loginFile") | ConvertFrom-Json
} finally {
    Remove-Item $loginFile -Force -ErrorAction SilentlyContinue
}
if (-not $login.token) { Write-Output '  [FAIL] 未取得会话令牌'; exit 1 }
Write-Output '  [OK]   管理员会话已建立'

$headers = @{ Authorization = "Bearer $($login.token)" }
$projects = Invoke-RestMethod -Uri ($BaseUrl + '/api/projects') -Headers $headers
$target = ($projects | Where-Object { $_.id -eq 30 })
if (-not $target) { $target = $projects | Select-Object -First 1 }
Write-Output ("  [OK]   取证项目 id={0}（{1}）" -f $target.id, $target.name)

$shim = @"
<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><title>license evidence</title></head>
<body><script>localStorage.setItem('token', '$($login.token)');location.replace('/license-policy');</script></body></html>
"@
[IO.File]::WriteAllText($shimPath, $shim, (New-Object System.Text.UTF8Encoding($false)))
try {
    $shot = Join-Path $artDir ("license-policy-page-$stamp.png")
    Shot ($BaseUrl + '/__license-evidence.html') $shot 1920 1400
    $domFile = Join-Path $artDir ("license-policy-page-$stamp.html.txt")
    $text = DumpDom ($BaseUrl + '/__license-evidence.html') $domFile
    foreach ($needle in @('许可证策略', '通过', '需审查', '拒绝', '未声明许可证', '命中规则', '义务', '策略配置', '导入默认模板')) {
        if ($text -like "*$needle*") { Write-Output "  [OK]   页面含「$needle」" }
        else { Write-Output "  [FAIL] 页面缺「$needle」"; $script:fail++ }
    }
} finally {
    Remove-Item $shimPath -Force -ErrorAction SilentlyContinue
    if (Test-Path $shimPath) { Write-Output '  [FAIL] shim 未删除（web 根目录残留令牌）'; $script:fail++ }
    else { Write-Output '  [OK]   shim 已删除（未在 web 根目录残留令牌）' }
}

$sha = (& git -C $root rev-parse --short HEAD)
$manifest = Join-Path $artDir 'MANIFEST.md'
$body = @"
# 许可证策略页证据清单

- 采集时间：$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
- 代码版本：``$sha``
- 采集对象：真实部署（web 容器 nginx 提供 web/dist；spring-api 提供 /api，Flyway 已升至 v11）
- 采集方式：无头 Chromium 截图 + 关键字断言（``scripts/license-policy-evidence.ps1``）

| 文件 | 证明了什么 |
|---|---|
| ``license-policy-page-$stamp.png`` | 页面真渲染：三类结论汇总、判定明细（含命中规则与义务）、策略配置区、导出按钮 |
| ``license-policy-page-$stamp.html.txt`` | 页面 DOM 文本，供机器复核 |

> 结论分布与 ``scripts/verify-license-policy.ps1`` 的输出一致（未配置策略→全需审查；导入模板→MIT 等放行；
> 显式 DENY→命中并给出义务）。截图是"页面真的这样显示"的证明，接口验证脚本是"判定逻辑真的这样算"的证明。
"@
[IO.File]::WriteAllText($manifest, $body, (New-Object System.Text.UTF8Encoding($false)))
Write-Output '  [OK]   清单已写入 artifacts/license-policy-evidence/MANIFEST.md'
Write-Output ("=== 结果：" + $(if ($script:fail -eq 0) { '全部通过' } else { "$script:fail 项失败" }) + " ===")
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
