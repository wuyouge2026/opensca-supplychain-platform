# engine-versions-check.ps1 - weekly engine version audit (ASCII only:
# PS5 parses .ps1 as GBK without BOM and breaks on CJK / brackets in strings)

$ErrorActionPreference = 'Stop'

$root     = 'D:\AI编程项目\供应链\opensca'
$probeDir = 'D:\AI编程项目\供应链\backups\engine-checks'
$logFile  = Join-Path $probeDir 'engine-check.log'
$stamp    = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

New-Item -ItemType Directory -Force -Path $probeDir | Out-Null

Push-Location $root
try {
    $out  = & python scripts\verify-engine-versions.py 2>&1
    $exit = $LASTEXITCODE
    $text = ($out | Out-String).Trim()

    $detailName = 'check_{0}.txt' -f (Get-Date -Format 'yyyyMMdd')
    $detail = Join-Path $probeDir $detailName
    Set-Content -Path $detail -Value $text -Encoding UTF8

    if ($exit -eq 0) {
        Add-Content -Path $logFile -Value ('{0} [OK] engine check passed (detail: {1})' -f $stamp, $detailName) -Encoding UTF8
        exit 0
    } else {
        Add-Content -Path $logFile -Value ('{0} [FAIL] engine check mismatch exit={1} (detail: {2})' -f $stamp, $exit, $detailName) -Encoding UTF8
        exit 1
    }
} catch {
    Add-Content -Path $logFile -Value ('{0} [ERROR] {1}' -f $stamp, $_.Exception.Message) -Encoding UTF8
    exit 1
} finally {
    Pop-Location
}
