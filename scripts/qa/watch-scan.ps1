# 轮询指定扫描任务直到终态（或超时），每 20s 打印状态变化
param([int]$ScanId = 52, [int]$Minutes = 35)
$end = (Get-Date).AddMinutes($Minutes)
$last = ''
while ((Get-Date) -lt $end) {
    $sql = "SELECT status, progress FROM opensca.scan_task WHERE id=$ScanId;"
    $row = ($sql | docker exec -i opensca-mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -B' 2>$null | Select-Object -First 1)
    if ($row -and $row -ne $last) {
        Write-Output ("[{0}] {1}" -f (Get-Date -Format HH:mm:ss), $row)
        $last = $row
    }
    if ($last -match 'COMPLETED|FAILED|CANCELLED') {
        Write-Output "SCAN${ScanId}_TERMINAL"
        exit 0
    }
    Start-Sleep -Seconds 20
}
Write-Output "SCAN${ScanId}_TIMEOUT"
exit 2
