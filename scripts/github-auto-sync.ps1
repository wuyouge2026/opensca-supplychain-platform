<#
.SYNOPSIS
    定时把 OpenSCA 仓库的改动同步到 GitHub（自动提交 + 推送）。

.DESCRIPTION
    为什么需要敏感文件守卫：自动提交会无条件提交工作区里的所有改动，一旦有人临时把
    .env、私钥、token 文件丢进仓库目录，就会连同历史一起推上远端。因此本脚本在提交前
    做两层检查（文件名黑名单 + 新增内容特征扫描），命中就中止并记录，宁可不推也不泄密。

    失败关闭：任何一步失败都不继续后续步骤（不提交、不推送），只写日志并返回非零退出码，
    等待下一个整点自动重试。

.PARAMETER DryRun
    只做检查并输出将要提交的内容，不执行 commit/push（用于人工验证与排障）。

.PARAMETER Branch
    推送目标分支，默认 master。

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
    exit 0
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
  & git push $Remote $Branch 2>&1 | ForEach-Object { if ($_ -notmatch '^\s*$') { Write-Log 'PUSH' $_ } }
  if ($LASTEXITCODE -ne 0) {
    Write-Log 'ERROR' ("推送失败（本地提交已保留，下轮自动重试）: {0}" -f $sha)
    exit 5
  }
  Write-Log 'INFO' ("推送成功: {0} -> {1}/{2}" -f $sha, $Remote, $Branch)
  exit 0
}
catch {
  Write-Log 'ERROR' ("异常中止: " + $_.Exception.Message)
  exit 9
}
finally {
  Pop-Location
}
