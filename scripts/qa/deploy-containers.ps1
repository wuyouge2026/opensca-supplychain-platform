# D9/D11 收尾：编译+单测 → 构建部署镜像（本地基础镜像，无需外网）→ 重启容器 → 8080 复验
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
Write-Output "[deploy] repo=$repo"

# a) 停掉宿主机 8090 验证实例（同时释放 target jar 的文件锁）
$conn = Get-NetTCPConnection -LocalPort 8090 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($conn) { Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 4; Write-Output "停止 8090 实例 pid=$($conn.OwningProcess)" }

# b) 编译 + 打包
Set-Location (Join-Path $repo 'spring-api')
& mvn -o -q -DskipTests package 2>&1 | Select-Object -Last 4
Write-Output "PACKAGE_EXIT=$LASTEXITCODE"
if (-not (Test-Path 'target/spring-api-0.1.0.jar')) { Write-Output 'PACKAGE_MISSING'; exit 1 }

# c) 后端 Python 单测（覆盖 D9/D11 改动）
Set-Location $repo
& '.venv/Scripts/python.exe' -m pytest opensca_scanner/tests -q --no-header 2>&1 | Select-Object -Last 4

# d) 构建部署镜像：以本地已有镜像为基础，仅替换 jar（本机无法访问 public.ecr.aws）
# ⚠️ spring-api/.dockerignore 里有 `target/`：直接 `COPY target/*.jar` 会报
#    “/target/spring-api-0.1.0.jar: not found”（实测踩过）。先把 jar 落到未被忽略的 deploy/ 再 COPY。
New-Item -ItemType Directory -Force -Path (Join-Path $repo 'spring-api\deploy') | Out-Null
Copy-Item (Join-Path $repo 'spring-api\target\spring-api-0.1.0.jar') (Join-Path $repo 'spring-api\deploy\app.jar') -Force
Set-Content -Path (Join-Path $repo 'spring-api\Dockerfile.deploy') -Encoding UTF8 -Value @'
# 离线部署用：以本地已有的 opensca-spring-api:latest 为基础镜像，仅替换应用 jar。
# 为什么需要它：本机 Docker 无法解析 public.ecr.aws，docker compose build 拉不到 maven/temurin 基础镜像；
# 该文件不改变运行契约（入口仍为 java -jar /app/app.jar），仅用于把最新构建产物装进镜像。
# 注：jar 先落到 deploy/ —— target/ 被 .dockerignore 排除，直接 COPY 会 not found。
FROM opensca-spring-api:latest
COPY deploy/app.jar /app/app.jar
'@
docker tag opensca-spring-api:latest opensca-spring-api:pre-d9d11 2>&1 | Out-Null
Set-Location (Join-Path $repo 'spring-api')
docker build -f Dockerfile.deploy -t opensca-spring-api:latest . 2>&1 | Select-Object -Last 5
Write-Output "IMAGE_BUILD_EXIT=$LASTEXITCODE"

# e) 重建容器（镜像已存在，compose 不会再去 build/pull）+ 重启扫描器容器加载 Python 改动
Set-Location $repo
docker compose up -d --force-recreate spring-api 2>&1 | Select-Object -Last 4
docker restart opensca-api 2>&1 | Out-Null

# f) 扫描器镜像补 git（“按仓库扫描”要 clone；2026-09-25 端到端实测暴露）
#    与 d) 同一思路：本机拉不到公网基础镜像，故以已有 opensca-scanner:latest 为基础分层重建；
#    仅当镜像里还没有 git 时才重建，避免每次部署都重跑。
$scannerHasGit = docker run --rm --entrypoint sh opensca-scanner:latest -c "command -v git >/dev/null 2>&1 && echo yes || echo no"
if ($scannerHasGit -ne 'yes') {
  docker tag opensca-scanner:latest opensca-scanner:pre-git 2>&1 | Out-Null
  Set-Content -Path (Join-Path $repo 'Dockerfile.scanner-deploy') -Encoding UTF8 -Value @'
# 本地分层重建：以已有 opensca-scanner:latest 为基础，仅补 git（按仓库扫描要 clone）
FROM opensca-scanner:latest
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
'@
  docker build -f (Join-Path $repo 'Dockerfile.scanner-deploy') -t opensca-scanner:latest $repo 2>&1 | Select-Object -Last 3
  docker compose up -d --force-recreate api worker 2>&1 | Select-Object -Last 2
} else {
  Write-Output '[deploy] 扫描器镜像已含 git，跳过重建'
}

Write-Output '=== 等待 8080 就绪 ==='
$ok = $false
$end = (Get-Date).AddMinutes(3)
while ((Get-Date) -lt $end) {
    try { if ((Invoke-WebRequest 'http://127.0.0.1:8080/api/health' -TimeoutSec 5 -UseBasicParsing).StatusCode -eq 200) { $ok = $true; break } } catch { }
    Start-Sleep -Seconds 6
}
Write-Output "HEALTH_8080=$ok"
docker ps --format '{{.Names}}|{{.Status}}' | Select-String 'spring-api|opensca-api'

Write-Output '=== 复验（对容器 8080） ==='
Set-Location $here
& pwsh -NoProfile -File (Join-Path $here 'with-env.ps1') verify_fixes.py 2>&1 | Select-Object -First 16
Write-Output 'DEPLOY_DONE'
