# opensca-mysql-backup.ps1 - OpenSCA MySQL daily backup (no inline Chinese comments:
# PS5 reads .ps1 as GBK unless BOM present; ASCII-only here to be safe)

$ErrorActionPreference = 'Stop'

$root      = 'D:\AI编程项目\供应链\opensca'
$backupDir = 'D:\AI编程项目\供应链\backups\mysql'
$retention = 14
$stamp     = Get-Date -Format 'yyyyMMdd_HHmmss'
$logFile   = Join-Path $backupDir 'backup.log'

function Write-Log {
  param([string]$Level, [string]$Message)
  $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
  Add-Content -Path $logFile -Value $line -Encoding UTF8
}

try {
  New-Item -ItemType Directory -Force -Path $backupDir | Out-Null

  $envFile  = Join-Path $root '.env'
  $password = (Select-String -Path $envFile -Pattern '^MYSQL_PASSWORD=').Line -replace '.*=', ''
  if (-not $password) { throw 'MYSQL_PASSWORD not found in .env' }

  $health = docker inspect opensca-mysql --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' 2>$null
  if ($health -ne 'healthy' -and $health -ne 'running') {
    throw "opensca-mysql container not usable (status: $health)"
  }

  $sw = [System.Diagnostics.Stopwatch]::StartNew()

  'SELECT 1;' | docker exec -i -e MYSQL_PWD=$password opensca-mysql mysql -uopensca opensca -N 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'MySQL connectivity check failed' }

  $sqlPath = Join-Path $backupDir ("opensca_{0}.sql" -f $stamp)
  # MYSQL_PWD env var instead of -p flag: avoids the stderr warning that PS5
  # treats as an error record (which would trip the catch block)
  $dumpArgs = 'exec -i -e MYSQL_PWD=' + $password +
    ' opensca-mysql mysqldump -uopensca' +
    ' --single-transaction --routines --triggers --default-character-set=utf8mb4 opensca'
  $proc = Start-Process -FilePath 'docker' -ArgumentList $dumpArgs `
    -RedirectStandardOutput $sqlPath -RedirectStandardError (Join-Path $backupDir 'dump-stderr.txt') `
    -NoNewWindow -PassThru -Wait
  if ($proc.ExitCode -ne 0) { throw ("mysqldump failed, exit " + $proc.ExitCode) }

  $sqlSize = (Get-Item $sqlPath).Length
  if ($sqlSize -lt 10KB) { throw ("dump suspiciously small: " + $sqlSize + " bytes") }
  $tail = Get-Content $sqlPath -Tail 3 -Encoding UTF8 | Out-String
  if ($tail -notmatch 'Dump completed') { throw 'dump incomplete: no Dump completed marker' }

  $zipPath = Join-Path $backupDir ("opensca_{0}.sql.zip" -f $stamp)
  Compress-Archive -Path $sqlPath -DestinationPath $zipPath -Force
  Remove-Item $sqlPath -Force
  $zipSize = [math]::Round((Get-Item $zipPath).Length / 1KB, 1)

  $old = @(Get-ChildItem $backupDir -Filter 'opensca_*.sql.zip' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -Skip $retention)
  foreach ($f in $old) { Remove-Item $f.FullName -Force }
  $pruned = $old.Count

  Write-Log 'INFO' ("backup ok: {0} ({1} KB, {2}s, pruned {3})" -f `
    (Split-Path $zipPath -Leaf), $zipSize, [int]$sw.Elapsed.TotalSeconds, $pruned)
  exit 0
}
catch {
  Write-Log 'ERROR' ($_.Exception.Message + ' | at: ' + $_.InvocationInfo.PositionMessage)
  # 连续失败告警：最近 3 条日志全 ERROR 时写 ALERT 文件（运维一眼可见）
  try {
    $recent = Get-Content $logFile -Tail 3 -Encoding UTF8
    if (($recent | Where-Object { $_ -match '\[ERROR\]' }).Count -ge 3) {
      Set-Content -Path (Join-Path $backupDir 'ALERT-BACKUP-FAILING.txt') -Value ("连续 3 次备份失败，最后一次: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -Encoding UTF8
      Write-Log 'ERROR' 'ALERT file written: ALERT-BACKUP-FAILING.txt'
    }
  } catch { }
  exit 1
}
