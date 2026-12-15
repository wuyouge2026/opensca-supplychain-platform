<#
  每日备份包装器 —— 供 Windows 计划任务调用（Windows + Docker Desktop 部署场景）。

  为什么单独写一个包装器，而不把 bash 路径直接写进计划任务：
    * Git Bash 的位置因机器而异（系统 Git / Fabric 工具链 / 用户目录），写死一个
      路径后换机器或工具链升级就会静默失效；
    * 计划任务只看退出码，所以这里必须把备份脚本的失败透传成非 0；
    * 输出要落日志，且必须是 UTF-8，否则 Windows PowerShell 5.1 默认 ANSI 会把中文写成乱码。

  关于流式日志（2026-12-15 实测问题）：
    * 旧实现用 `& $bash ... 2>&1 | Out-String` 一次性缓冲全部输出，并且打开
      $ErrorActionPreference='Stop'；NativeCommandError 触发终止后，磁盘写满的
      真实错误在日志里只剩一行，甚至丢失。现在改成逐行写日志文件（不再用
      Out-String），并让 stderr 不打断原生进程输出。
    * 失败时 backup.sh 会写 backups/LAST_FAILED；若包装器自身失败（例如找不到
      bash），这里补写 LAST_FAILED，保证非 0 退出与失败标记成对出现。

  手动验证：
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup-daily.ps1

  计划任务当前由用户主动禁用（OpenSCA-Daily-Backup = Disabled）。
  本脚本不会改任务状态；重新启用方法见 docs/ops/backup-restore.md。
#>
[CmdletBinding()]
param(
  # 传给 backup.sh：mysql / minio / all（默认 all）
  [string]$Mode = 'all'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$backupsDir = Join-Path $repo 'backups'
$log = Join-Path $backupsDir 'backup.log'
$failedMarker = Join-Path $backupsDir 'LAST_FAILED'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$startUtc = [DateTime]::UtcNow
$failedMarkerBefore = $null
if (Test-Path $failedMarker) {
  $failedMarkerBefore = (Get-Item $failedMarker).LastWriteTimeUtc
}

function Write-Log([string]$text) {
  if (-not (Test-Path $backupsDir)) { New-Item -ItemType Directory -Path $backupsDir -Force | Out-Null }
  [IO.File]::AppendAllText($log, $text + [Environment]::NewLine, $utf8NoBom)
}

function Write-FailedMarker([string]$reason, [int]$exitCode) {
  try {
    if (-not (Test-Path $backupsDir)) { New-Item -ItemType Directory -Path $backupsDir -Force | Out-Null }
    $lines = @(
      ("timestamp={0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')),
      ("reason={0}" -f ($reason -replace '[\r\n]+', ' ')),
      ("mode={0}" -f $Mode),
      ("exit_code={0}" -f $exitCode),
      "source=backup-daily.ps1"
    )
    [IO.File]::WriteAllText($failedMarker, ($lines -join [Environment]::NewLine) + [Environment]::NewLine, $utf8NoBom)
  } catch {
    # 连失败标记都写不了（例如磁盘彻底写满）时，至少让调用方看到非 0 退出。
  }
}

function Test-BashMarkedFailure {
  if (-not (Test-Path $failedMarker)) { return $false }
  $markerUtc = (Get-Item $failedMarker).LastWriteTimeUtc
  if ($null -eq $failedMarkerBefore) { return $true }
  return ($markerUtc -gt $failedMarkerBefore)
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
  $reason = '未找到 bash.exe，备份未执行（请确认已安装 Git for Windows）'
  Write-Log ("[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $reason)
  Write-FailedMarker $reason 2
  exit 2
}

Write-Log ("[{0}] ===== 每日备份开始（mode={1}）=====" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Mode)
$code = 1
try {
  Push-Location $repo
  # bash 输出是 UTF-8；而 powershell.exe(5.1) 默认按 ANSI/OEM 代码页解码原生输出，
  # 计划任务里没有终端上下文时会把中文写成乱码 —— 这里显式指定 UTF-8。
  $prevEncoding = [Console]::OutputEncoding
  $prevEAP = $ErrorActionPreference
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
  # 原生命令写 stderr（例如 docker/mysqldump 报错）时，继续消费输出而不是立刻抛出
  # NativeCommandError；真实的退出码由 $LASTEXITCODE 传递。
  $ErrorActionPreference = 'Continue'
  try {
    # 用相对路径调用，避免中文路径经 MSYS 转换后失真。
    # 逐行流式写入日志：不缓冲全量输出、不用 Out-String。
    & $bash 'scripts/backup.sh' $Mode 2>&1 | ForEach-Object {
      Write-Log ([string]$_)
    }
    $code = $LASTEXITCODE
    if ($null -eq $code) { $code = 1 }
  } finally {
    $ErrorActionPreference = $prevEAP
    [Console]::OutputEncoding = $prevEncoding
  }
} catch {
  $code = 1
  try {
    Write-Log ("[{0}] 包装器捕获异常：{1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), ([string]$_).Trim())
  } catch {
    # 日志路径本身不可写时，不吞掉退出码；下面仍会尝试写 LAST_FAILED。
  }
} finally {
  Pop-Location
}

if ($code -ne 0 -and -not (Test-BashMarkedFailure)) {
  $reason = "backup.sh 退出码 ${code}，详见 backups/backup.log"
  Write-FailedMarker $reason $code
  try { Write-Log ("[{0}] 已补充失败标记：{1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $reason) } catch { }
}
Write-Log ("[{0}] ===== 结束，退出码 {1} =====" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $code)
exit $code
