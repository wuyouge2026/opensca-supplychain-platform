<#
.SYNOPSIS
    定时把 OpenSCA 仓库的改动做成**本地提交**（不推送）。

.DESCRIPTION
    为什么只提交不推送：推送要经过 Fabric 安全提交通道（带质量门禁与状态追溯），
    自动化直接 push 会绕过它。所以定时任务只负责把工作区改动落成规范的本地提交，
    推送由人工确认后走受控通道。

    为什么需要敏感文件守卫：自动提交会无条件提交工作区里的所有改动，一旦有人临时把
    .env、私钥、token 文件丢进仓库目录，就会钻进提交历史。因此本脚本在提交前做两层检查
    （文件名黑名单 + 新增内容特征扫描），命中就中止并记录，宁可不提交也不留痕。

    失败关闭：任何一步失败都不继续，只写日志并返回非零退出码，等待下一次调度。

.PARAMETER DryRun
    只做检查并输出将要提交的内容，不执行 commit（用于人工验证与排障）。

.PARAMETER Branch
    参照分支，默认 master。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/github-auto-sync.ps1 -DryRun
#>
param(
  [switch]$DryRun,
  [string]$Branch = "master",
  [string]$Remote = "origin"
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$logFile = Join-Path $repoRoot '.git\auto-sync.log'

function Write-Log([string]$level, [string]$message) {
  $line = "{0}`t{1}`t{2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $level, $message
  Add-Content -Path $logFile -Value $line -Encoding UTF8
  Write-Host $line
}

<# 把 git 命令的 stdout/stderr 都重定向到临时文件再读回来。
   为什么不用 2>&1 合流：PowerShell 5.1 会把原生命令的 stderr 包成 ErrorRecord，
   Out-String 后就是一堆 CategoryInfo 噪声，日志变得没法读。 #>
function Invoke-GitCapture([string[]]$gitArgs) {
  $tmp = [System.IO.Path]::GetTempFileName()
  try {
    $quoted = ($gitArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    & cmd /c "git $quoted > `"$tmp`" 2>&1" | Out-Null
    $code = $LASTEXITCODE
    $output = if (Test-Path $tmp) { (Get-Content $tmp -Raw -ErrorAction SilentlyContinue) } else { '' }
    [pscustomobject]@{ Code = $code; Output = $output }
  }
  finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

# 文件名黑名单：这些文件一旦出现在改动清单里，直接中止
$forbiddenNamePatterns = @(
  '(^|/)\.env($|\.)', '\.pem$', '\.key$', '\.p12$', '\.pfx$', '\.jks$', '\.keystore$',
  '(^|/)id_rsa', '(^|/)id_ed25519', '(^|/)credentials', '(^|/)\.npmrc$', '(^|/)\.pypirc$',
  'token.*\.json$', '(^|/)secrets?\.(json|ya?ml|txt)$'
)
# 新增内容特征：私钥/常见 token 前缀
$secretContentPattern = 'BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}'

try {
  Push-Location $repoRoot

  $status = & git status --porcelain
  if (-not $status) {
    Write-Log 'INFO' '无改动，跳过（不产生空提交）'
    exit 0
  }

  # ── 守卫 1：文件名黑名单 ────────────────────────────────
  $hits = @()
  foreach ($line in $status) {
    $path = $line.Substring(3).Trim().Trim('"')
    $full = Join-Path $repoRoot $path
    if (-not (Test-Path $full)) { continue }
    foreach ($pattern in $forbiddenNamePatterns) {
      if ($path -match $pattern) { $hits += $path; break }
    }
  }
  if ($hits.Count -gt 0) {
    Write-Log 'ABORT' ("检测到疑似敏感文件，已中止同步: " + ($hits -join ', '))
    exit 2
  }

  # ── 守卫 2：新增/修改文件内容特征 ───────────────────────
  $contentHits = @()
  foreach ($line in $status) {
    $path = $line.Substring(3).Trim().Trim('"')
    $full = Join-Path $repoRoot $path
    if (-not (Test-Path $full -PathType Leaf)) { continue }
    $size = (Get-Item $full).Length
    if ($size -gt 2MB) { continue }   # 大文件不做内容扫描（多为二进制/产物）
    $match = Select-String -Path $full -Pattern $secretContentPattern -List -ErrorAction SilentlyContinue
    if ($match) { $contentHits += $path }
  }
  if ($contentHits.Count -gt 0) {
    Write-Log 'ABORT' ("文件内容命中密钥特征，已中止同步: " + ($contentHits -join ', '))
    exit 2
  }

  $changeCount = ($status | Measure-Object).Count
  if ($DryRun) {
    Write-Log 'DRYRUN' ("守卫通过；待提交 $changeCount 项：" + (($status | ForEach-Object { $_.Substring(3).Trim() }) -join ', '))
    # 顺带验证“凭据 + 网络 + 远端可写”这条链路（--dry-run 不会真的推送，也不改动远端）
    $probe = Invoke-GitCapture @('push', '--dry-run', $Remote, $Branch)
    $probeTail = (($probe.Output -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' | ')
    if ($probe.Code -eq 0) { Write-Log 'DRYRUN' ("推送链路自检通过（--dry-run）: {0}" -f $probeTail) }
    else { Write-Log 'ERROR' ("推送链路自检失败 code={0}: {1}" -f $probe.Code, $probeTail) }
    exit $probe.Code
  }

  # ── 提交 ───────────────────────────────────────────────
  & git add -A
  if ($LASTEXITCODE -ne 0) { Write-Log 'ERROR' 'git add 失败'; exit 3 }

  $staged = & git diff --cached --name-only
  if (-not $staged) { Write-Log 'INFO' '暂存区为空，跳过提交'; exit 0 }

  $message = "chore(sync): 自动同步 $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
  & git commit -m $message --quiet
  if ($LASTEXITCODE -ne 0) { Write-Log 'ERROR' 'git commit 失败'; exit 4 }
  $sha = (& git rev-parse --short HEAD)
  Write-Log 'INFO' ("已提交 {0}（{1} 个文件）" -f $sha, ($staged | Measure-Object).Count)

  # ── 推送 ───────────────────────────────────────────────
  $env:GIT_TERMINAL_PROMPT = '0'   # 绝不交互等待；无凭据就直接失败留给下一轮
  # git 的进度与错误都写 stderr；$ErrorActionPreference='Stop' 会把 2>&1 合流后的 stderr
  # 当成终止错误（实测推送成功却记成失败）。这里显式降为 Continue 并自行判断退出码。
  # ── 只做本地提交；推送由人工在 Fabric 安全提交通道确认 ──
  $aheadProbe = Invoke-GitCapture @('rev-list', '--count', "$Remote/$Branch..HEAD")
  $ahead = if ($aheadProbe.Code -eq 0) { $aheadProbe.Output.Trim() } else { '未知' }

  # 顺手做一次推送链路自检（--dry-run 不会真的推送），提前暴露凭据/网络问题
  $pushProbe = Invoke-GitCapture @('push', '--dry-run', $Remote, $Branch)
  $linkState = if ($pushProbe.Code -eq 0) { '推送链路可用' } else { '推送链路不可用（请检查凭据/网络）' }

  Write-Log 'INFO' ("本地提交完成: {0}（本分支领先 {1}/{2} {3} 个提交）" -f $sha, $Remote, $Branch, $ahead)
  Write-Log 'INFO' ("未推送：推送需人工确认，走 Fabric 安全提交通道；{0}" -f $linkState)
  exit 0
}
catch {
  Write-Log 'ERROR' ("异常中止: " + $_.Exception.Message)
  exit 9
}
finally {
  Pop-Location
}