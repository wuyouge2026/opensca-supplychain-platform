# 在宿主机以 8090 端口启动**当前工作区代码**的 Spring 后端（不依赖 Docker 镜像重建）。
# 用途：验证 D1/D2/D3/D5(精确进度)/D6/D7/D8 的运行期行为；复用容器化的 MySQL/Redis/MinIO/扫描器。
# 凭据从仓库 .env 注入，不打印。
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$repo = $null
$probe = $here
while ($probe -and -not $repo) {
    foreach ($cand in @($probe, (Join-Path $probe 'opensca'))) {
        if ((Test-Path (Join-Path $cand 'web\src')) -and (Test-Path (Join-Path $cand 'spring-api'))) { $repo = $cand; break }
    }
    if ($repo) { break }
    $probe = Split-Path $probe -Parent
}
if (-not $repo) { Write-Output '[FAIL] 未找到仓库根'; exit 1 }

$envMap = @{}
Get-Content (Join-Path $repo '.env') -Encoding UTF8 | ForEach-Object {
    $line = $_.Trim()
    if ($line -eq '' -or $line.StartsWith('#') -or -not $line.Contains('=')) { return }
    $kv = $line.Split('=', 2)
    $envMap[$kv[0].Trim()] = $kv[1].Trim().Trim('"').Trim("'")
}

$env:SERVER_PORT = '8090'
$env:SPRING_DATASOURCE_URL = 'jdbc:mysql://127.0.0.1:3307/opensca?useUnicode=true&characterEncoding=utf8&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=Asia/Shanghai'
$env:SPRING_DATASOURCE_USERNAME = $envMap['MYSQL_USER']
$env:SPRING_DATASOURCE_PASSWORD = $envMap['MYSQL_PASSWORD']
$env:SPRING_REDIS_HOST = '127.0.0.1'
$env:SPRING_REDIS_PORT = '6379'
$env:MINIO_ENDPOINT = 'http://127.0.0.1:9000'
$env:MINIO_ACCESS_KEY = $envMap['MINIO_ROOT_USER']
$env:MINIO_SECRET_KEY = $envMap['MINIO_ROOT_PASSWORD']
$env:OPENSCA_JWT_SECRET = $envMap['OPENSCA_JWT_SECRET']
$env:OPENSCA_INTERNAL_TOKEN = $envMap['OPENSCA_INTERNAL_TOKEN']
$env:OPENSCA_ADMIN_USERNAME = $envMap['OPENSCA_ADMIN_USERNAME']
$env:OPENSCA_ADMIN_PASSWORD = $envMap['OPENSCA_ADMIN_PASSWORD']
$env:SCANNER_BASE_URL = 'http://127.0.0.1:8000/api/internal/scanner'
$env:SCANNER_BUSINESS_URL = 'http://127.0.0.1:8000/api'
$env:SCANNER_GRAPH_URL = 'http://127.0.0.1:8000/api/internal/graph/supply-chain'
# 回收器参数：调小阈值便于验证（真实默认 30 分钟）
$env:OPENSCA_SCAN_STALE_MINUTES = '30'
$env:OPENSCA_SCAN_REAPER_INITIAL_DELAY_MS = '20000'
$env:OPENSCA_SCAN_REAPER_INTERVAL_MS = '60000'

Write-Output ("[spring8090] repo={0}" -f $repo)
Set-Location (Join-Path $repo 'spring-api')
# 用打包好的可执行 jar 启动（spring-boot:run 在本机环境下找不到主类）
$jar = 'target/spring-api-0.1.0.jar'
$java = 'java'
& $java -jar $jar 2>&1 | Tee-Object -FilePath (Join-Path $here 'spring-8090.log')
