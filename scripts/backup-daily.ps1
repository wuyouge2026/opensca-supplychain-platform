<#
  每日备份包装器 —— 供 Windows 计划任务调用（Windows + Docker Desktop 部署场景）。

  为什么单独写一个包装器，而不把 bash 路径直接写进计划任务：
    * Git Bash 的位置因机器而异（系统 Git / Fabric 工具链 / 用户目录），写死一个
      路径后换机器或工具链升级就会静默失效；
    * 计划任务只看退出码，所以这里必须把备份脚本的失败透传成非 0；
    * 输出要落日志，且必须是 UTF-8，否则 Windows PowerShell 5.1 默认 ANSI 会把中文写成乱码。

  手动验证：
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup-daily.ps1
#>
[CmdletBinding()]
param(
  # 传给 backup.sh：mysql / minio / all（默认 all）
  [string]$Mode = 'all'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$log = Join-Path $repo 'backups\backup.log'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Log([string]$text) {
  $dir = Split-Path -Parent $log
  if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  [IO.File]::AppendAllText($log, $text + [Environment]::NewLine, $utf8NoBom)
}

function Resolve-Bash {
  $candidates = @(
    'C:\Program Files\Git\bin\bash.exe',
    'C:\Program Files\Git\usr\bin\bash.exe',
    (Join-Path $env:LOCALAPPDATA 'Programs\Git\bin\bash.exe')
  )
  # Fabric 工具链自带的 Git（版本目录会变，所以扫目录而不是写死版本号）
  $toolchain = Join-Path $env:LOCALAPPDATA '.qax-fabric\toolchains\git'
  if (Test-Path $toolchain) {
    Get-ChildItem $toolchain -Directory -ErrorAction SilentlyContinue |
      ForEach-Object { $candidates += (Join-Path $_.FullName 'bin\bash.exe') }
  }
  # PATH 上的 git：<root>\cmd\git.exe 对应的 bash 在 <root>\bin\bash.exe
  $git = Get-Command git -ErrorAction SilentlyContinue
  if ($git -and $git.Source) {
    $root = Split-Path -Parent (Split-Path -Parent $git.Source)
    $candidates += (Join-Path $root 'bin\bash.exe')
  }
  foreach ($c in $candidates) {
    if ($c -and (Test-Path $c)) { return $c }
  }
  return $null
}

$bash = Resolve-Bash
if (-not $bash) {
  Write-Log ("[{0}] 未找到 bash.exe，备份未执行（请确认已安装 Git for Windows）" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
  exit 2
}

Write-Log ("[{0}] ===== 每日备份开始（mode={1}）=====" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Mode)
$output = ''
$code = 1
try {
  Push-Location $repo
  # bash 输出是 UTF-8；而 powershell.exe(5.1) 默认按 ANSI/OEM 代码页解码原生输出，
  # 计划任务里没有终端上下文时会把中文写成乱码 —— 这里显式指定 UTF-8。
  $prevEncoding = [Console]::OutputEncoding
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
  try {
    # 用相对路径调用，避免中文路径经 MSYS 转换后失真
    $output = & $bash 'scripts/backup.sh' $Mode 2>&1 | Out-String
    $code = $LASTEXITCODE
  } finally {
    [Console]::OutputEncoding = $prevEncoding
  }
} catch {
  $output = $output + ($_ | Out-String)
  $code = 1
} finally {
  Pop-Location
}
if ($output) { Write-Log $output.TrimEnd() }
Write-Log ("[{0}] ===== 结束，退出码 {1} =====" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $code)
exit $code