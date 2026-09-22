<#
.SYNOPSIS
  把 GitHub PAT 写入 .env 的 RENOVATE_TOKEN——不回显、不进 shell 历史、不写其它文件。

.DESCRIPTION
  为什么不让人手抄/粘到命令行：PAT 是凭据。
    - 贴进聊天记录 → 留副本；
    - 作为命令行参数 → 进 shell 历史；
    - 手工编辑 .env → 容易误删相邻行。
  这里用 Read-Host -AsSecureString 读入，只替换 RENOVATE_TOKEN= 那一行，
  .env 其余内容原样保留；写完把明文变量置空并触发一次 GC。

.PARAMETER Token
  直接传 SecureString（自动化用）。不传则交互输入。

.PARAMETER Clear
  清空 RENOVATE_TOKEN（回滚用）。

.PARAMETER DryRun
  写完后跑一次 Renovate 空跑（--dry-run=lookup：只查不建 PR，需要联网拉镜像）。

.EXAMPLE
  pwsh -File scripts/set-renovate-token.ps1
  pwsh -File scripts/set-renovate-token.ps1 -DryRun
  pwsh -File scripts/set-renovate-token.ps1 -Clear
#>
param(
  [securestring]$Token,
  [switch]$Clear,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot '.env'
if (-not (Test-Path $envPath)) { throw "找不到 .env：$envPath（先 cp .env.example .env）" }

$plain = ''
$length = 0
if (-not $Clear) {
  if (-not $Token) {
    $Token = Read-Host -AsSecureString -Prompt '粘贴 GitHub PAT（输入不回显，回车结束）'
  }
  $plain = [System.Net.NetworkCredential]::new('', $Token).Password
  if ([string]::IsNullOrWhiteSpace($plain)) { throw 'token 为空，已中止（.env 未改动）' }
  $length = $plain.Length
  if ($plain.StartsWith('github_pat_')) { $kind = 'fine-grained PAT' }
  elseif ($plain.StartsWith('ghp_')) { $kind = '经典 PAT' }
  else { $kind = '前缀不是 github_pat_ / ghp_（继续写入，但请确认拿的不是别的凭据）' }
  "识别为：$kind（长度 $length）"
}

$content = [IO.File]::ReadAllText($envPath)
# [^\r\n]* 而不是 .* —— 后者的 $ 会吃掉 CR，导致整份 .env 的行尾风格变混
if ($content -match '(?m)^RENOVATE_TOKEN=') {
  $content = [regex]::Replace($content, '(?m)^RENOVATE_TOKEN=[^\r\n]*', "RENOVATE_TOKEN=$plain")
  $action = '已替换'
} else {
  if ($content.Length -and -not $content.EndsWith("`n")) { $content += "`r`n" }
  $content += "RENOVATE_TOKEN=$plain`r`n"
  $action = '已追加'
}
[IO.File]::WriteAllText($envPath, $content, (New-Object System.Text.UTF8Encoding($false)))

# 尽快丢掉明文（SecureString → String 这一步无法完全避免，但至少不留在变量里）
$plain = $null
[GC]::Collect()

if ($Clear) {
  "RENOVATE_TOKEN $action 为空值（.env 其余内容未动）"
} else {
  "RENOVATE_TOKEN $action：$envPath（长度 $length，未回显；文件里只有它自己，无其它副本）"
}

if ($DryRun) {
  ''
  '—— Renovate 空跑（--dry-run=lookup：只查不建 PR）——'
  Push-Location $repoRoot
  try {
    docker compose --profile renovate -f docker-compose.renovate.yml run --rm renovate --dry-run=lookup
  } finally {
    Pop-Location
  }
  '—— 空跑结束：日志里出现 DRY-RUN、且没有 401/403/Bad credentials 即为通过 ——'
}
