# 供应链拓扑附录端到端验证（T4）
# 凭据只从 .env 读取、只用于请求头，不打印到输出。
$ErrorActionPreference = 'Stop'
$root = 'D:/AI编程项目/供应链/opensca'
$envMap = @{}
Get-Content "$root/.env" -Encoding UTF8 | ForEach-Object {
  if ($_ -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$') { $envMap[$Matches[1]] = $Matches[2].Trim().Trim('"') }
}
$user = $envMap['OPENSCA_ADMIN_USERNAME']
$pass = $envMap['OPENSCA_ADMIN_PASSWORD']
$base = 'http://127.0.0.1:8080/api'

$login = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType 'application/json' `
  -Body (@{ username = $user; password = $pass } | ConvertTo-Json -Compress)
$token = $login.token
if (-not $token) { throw "登录未返回 token" }
$headers = @{ Authorization = "Bearer $token" }
Write-Output "[1] 管理员登录成功，角色=$($login.role)"

$projects = Invoke-RestMethod -Uri "$base/projects" -Headers $headers
Write-Output "[2] 项目数=$(@($projects).Count)"

$hit = $null
foreach ($p in $projects) {
  try {
    $g = Invoke-RestMethod -Uri "$base/projects/$($p.id)/supply-chain-graph" -Headers $headers
    if ($g.nodes.Count -gt 0) { $hit = [pscustomobject]@{ p = $p; g = $g }; break }
  } catch { }
}
if (-not $hit) { throw "没有找到有图数据的项目，无法验证附录" }
Write-Output "[3] 选中项目 id=$($hit.p.id) 节点=$($hit.g.nodes.Count) 边=$($hit.g.edges.Count) notice='$($hit.g.notice)'"

$tmp = Join-Path $env:TEMP 'topology-appendix-check.html'
Invoke-WebRequest -Uri "$base/projects/$($hit.p.id)/supply-chain-graph/appendix" -Headers $headers -OutFile $tmp
$html = [IO.File]::ReadAllText($tmp)
Write-Output "[4] 附录字节数=$($html.Length)"
$checks = [ordered]@{
  '标题'         = '供应链依赖拓扑附录'
  '关键路径章节' = '关键路径（风险沿链路传导）'
  'Top 节点章节' = 'Top 风险节点'
  '边明细章节'   = '依赖边明细'
  '节点清单章节' = '节点清单'
  '生成人'       = $user
  '口径说明'     = '累计风险分最高'
}
foreach ($k in $checks.Keys) {
  $ok = $html.Contains($checks[$k])
  Write-Output ("    {0,-12} {1}" -f $k, ($(if ($ok) { 'OK' } else { '缺失' })))
}
if ($html.Contains('数据完整性提示')) { Write-Output "    数据完整性提示 出现（notice 非空）" }

# 非管理员必须 403（附录是对外交付物）
$viewer = $envMap['OPENSCA_VIEWER_USERNAME']
$viewerPass = $envMap['OPENSCA_VIEWER_PASSWORD']
if ($viewer -and $viewerPass) {
  try {
    $lv = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType 'application/json' `
      -Body (@{ username = $viewer; password = $viewerPass } | ConvertTo-Json -Compress)
    try {
      Invoke-WebRequest -Uri "$base/projects/$($hit.p.id)/supply-chain-graph/appendix" `
        -Headers @{ Authorization = "Bearer $($lv.token)" } -OutFile (Join-Path $env:TEMP 'nope.html') | Out-Null
      Write-Output "[5] 非管理员竟然下载成功 —— 不符合预期（应为 403）"
    } catch {
      Write-Output "[5] 非管理员导出被拒：HTTP $($_.Exception.Response.StatusCode.value__)（预期 403）"
    }
  } catch { Write-Output "[5] 无只读账号可验证越权（跳过）：$($_.Exception.Message)" }
} else {
  Write-Output "[5] .env 未提供 viewer 账号，跳过越权验证"
}
Write-Output "[6] 附录样例已落盘：$tmp"
