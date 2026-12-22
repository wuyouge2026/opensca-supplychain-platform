# 更新 Trivy 离线漏洞数据库（需在可联网窗口执行）
#
# 用法：
#   pwsh -File scripts/ops/refresh-trivy-db.ps1
#   pwsh -File scripts/ops/refresh-trivy-db.ps1 -Container opensca-opensca-go-1
#
# 说明：Go 扫描默认 OPENSCA_NETWORK_MODE=offline，不会自动联网更新 DB；
# 本脚本直接调用容器内 trivy 下载/更新 DB 到共享缓存卷（/app/.cache/trivy），
# 完成后无需重启 Go 副本，后续离线扫描即使用新库。
[CmdletBinding()]
param(
    [string]$Container = 'opensca-opensca-go-1',
    [string]$CacheDir = '/app/.cache/trivy'
)

$ErrorActionPreference = 'Stop'

Write-Host "▶ 更新 Trivy DB（container=$Container cache=$CacheDir）..." -ForegroundColor Cyan
docker exec $Container trivy image --download-db-only --cache-dir $CacheDir
if ($LASTEXITCODE -ne 0) {
    Write-Error "Trivy DB 更新失败（exit=$LASTEXITCODE）。请检查容器网络/镜像源可达性后重试。"
    exit 1
}
Write-Host "✔ Trivy DB 更新完成；离线扫描会直接复用该缓存。" -ForegroundColor Green
