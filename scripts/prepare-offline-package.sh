#!/bin/bash
# ═══════════════════════════════════════════════════════════
# 离线部署包准备脚本 — 在**有网环境**运行
# ═══════════════════════════════════════════════════════════
#
# 用法：
#   ./scripts/prepare-offline-package.sh [output_dir]
#
# 默认输出到 ./offline-deployment/
#
# 功能：
#   1. 拉取所有必需的 Docker 基础镜像并导出为 .tar
#   2. 下载 Python pip wheel 包
#   3. 缓存 npm 依赖
#   4. 缓存 Maven 依赖
#   5. 下载 OpenSCA CLI Linux 二进制
#   6. 下载可选外部工具（Trivy / OSV-Scanner）
#   7. 生成部署脚本
# ═══════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUTPUT_DIR="${1:-${PROJECT_DIR}/offline-deployment}"
mkdir -p "${OUTPUT_DIR}"

log_info()  { echo -e "\033[34m[INFO]\033[0m  $1"; }
log_ok()    { echo -e "\033[32m[OK]\033[0m    $1"; }
log_warn()  { echo -e "\033[33m[WARN]\033[0m  $1"; }
log_error() { echo -e "\033[31m[ERROR]\033[0m $1"; }
log_step()  { echo -e "\n\033[36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"; echo -e "\033[33m  ▶ $1\033[0m"; echo -e "\033[36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m"; }

# ═══════════════════════════════════════════════════════════════
# 步骤 1: Docker 镜像拉取与导出
# ═══════════════════════════════════════════════════════════════
pull_and_save_images() {
    log_step "步骤 1: Docker 镜像拉取与导出"

    IMAGES_DIR="${OUTPUT_DIR}/docker-images"
    mkdir -p "${IMAGES_DIR}"

    # 必须的基础镜像
    IMAGES=(
        "public.ecr.aws/docker/library/mysql:8.4"
        "public.ecr.aws/docker/library/redis:7-alpine"
        "quay.io/minio/minio:RELEASE.2024-12-18T13-15-44Z"
        "public.ecr.aws/docker/library/nginx:1.27-alpine"
        "public.ecr.aws/docker/library/python:3.13-slim"
        "public.ecr.aws/docker/library/node:22-alpine"
        "public.ecr.aws/docker/library/maven:3.9.9-eclipse-temurin-21"
        "public.ecr.aws/docker/library/eclipse-temurin:21-jre"
    )

    # 可选镜像
    OPTIONAL_IMAGES=(
        "aboutcode/scancode-toolkit:latest"
    )

    for img in "${IMAGES[@]}"; do
        local safe_name
        safe_name=$(echo "${img}" | tr '/:' '_')
        local tar_path="${IMAGES_DIR}/${safe_name}.tar"
        if [ -f "${tar_path}" ]; then
            log_ok "已存在: ${img} (跳过)"
        else
            log_info "拉取镜像: ${img}"
            docker pull "${img}" 2>&1 | tail -1 || {
                log_warn "拉取失败，跳过: ${img}"
                continue
            }
            log_info "导出: ${tar_path}"
            docker save "${img}" -o "${tar_path}"
            log_ok "导出完成: $(du -h "${tar_path}" | cut -f1)"
        fi
    done

    log_info "可选镜像（按需）..."
    for img in "${OPTIONAL_IMAGES[@]}"; do
        local safe_name
        safe_name=$(echo "${img}" | tr '/:' '_')
        local tar_path="${IMAGES_DIR}/${safe_name}.tar"
        if [ ! -f "${tar_path}" ]; then
            log_info "拉取 ${img}..."
            docker pull "${img}" 2>&1 | tail -1 && docker save "${img}" -o "${tar_path}" && log_ok "${img} 导出完成"
        else
            log_ok "已存在: ${img}"
        fi
    done

    # 生成加载脚本
    cat > "${IMAGES_DIR}/load-images.sh" << 'SCRIPT'
#!/bin/bash
# 离线加载所有 Docker 镜像
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
for tar_file in "${SCRIPT_DIR}"/*.tar; do
    if [ -f "${tar_file}" ]; then
        echo "[load] 加载: $(basename "${tar_file}")"
        docker load -i "${tar_file}"
    fi
done
echo "[load] 所有镜像加载完成"
SCRIPT
    chmod +x "${IMAGES_DIR}/load-images.sh"
    log_ok "镜像加载脚本已生成: ${IMAGES_DIR}/load-images.sh"
}

# ═══════════════════════════════════════════════════════════════
# 步骤 2: Python pip wheel 包下载
# ═══════════════════════════════════════════════════════════════
download_python_wheels() {
    log_step "步骤 2: Python pip wheel 包下载"

    PYTHON_DIR="${OUTPUT_DIR}/python-packages"
    mkdir -p "${PYTHON_DIR}"

    # 生成 requirements.txt（去重后）
    cat > "${PYTHON_DIR}/requirements.txt" << 'EOF'
# OpenSCA Scanner — Python 运行依赖
# 生成时间: 2026-06-30
fastapi>=0.115
uvicorn[standard]>=0.34
celery>=5.4
httpx>=0.27
jinja2>=3.0
minio>=7.2
numpy>=1.26
pydantic>=2.0,<3.0
pydantic-settings>=2.0
python-multipart>=0.0.9
pyyaml>=6.0
redis>=5.0
requests>=2.31
rich>=13.0
typer>=0.12
psycopg2-binary>=2.9
python-docx>=1.1
docxtpl>=0.20
pyyaml>=6.0
gunicorn>=23.0

# PDF 报告（可选）
# playwright>=1.40

# AI 模型训练（可选，仅在训练环境需要）
# torch>=2.2
# transformers>=4.40
# scikit-learn>=1.4
# datasets>=2.19
# onnx>=1.16
# onnxruntime>=1.18
EOF

    log_info "下载 wheel 包至: ${PYTHON_DIR}/packages/"
    pip download \
        -r "${PYTHON_DIR}/requirements.txt" \
        -d "${PYTHON_DIR}/packages/" \
        --only-binary=:all: \
        --platform manylinux2014_x86_64 \
        --platform linux_x86_64 \
        --python-version 3.13 \
        2>&1 | tail -5 || log_warn "部分包下载失败（可能是纯源码包，已跳过）"

    # 对于纯源码包，补充下载
    pip download \
        -r "${PYTHON_DIR}/requirements.txt" \
        -d "${PYTHON_DIR}/packages/" \
        --no-binary=:none: \
        2>&1 | tail -5 || true

    # 生成安装脚本
    cat > "${PYTHON_DIR}/install-python-deps.sh" << 'SCRIPT'
#!/bin/bash
# 离线安装 Python 依赖
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
pip install --no-index \
    --find-links "${SCRIPT_DIR}/packages" \
    -r "${SCRIPT_DIR}/requirements.txt"
echo "[install] Python 依赖安装完成"
SCRIPT
    chmod +x "${PYTHON_DIR}/install-python-deps.sh"

    local count
    count=$(find "${PYTHON_DIR}/packages" -name "*.whl" -o -name "*.tar.gz" 2>/dev/null | wc -l)
    log_ok "下载完成: ${count} 个包"
}

# ═══════════════════════════════════════════════════════════════
# 步骤 3: npm 离线缓存
# ═══════════════════════════════════════════════════════════════
cache_npm_deps() {
    log_step "步骤 3: npm 依赖离线缓存"

    NPM_DIR="${OUTPUT_DIR}/npm-cache"
    mkdir -p "${NPM_DIR}"

    if [ -f "${PROJECT_DIR}/web/package.json" ]; then
        log_info "使用 npm pack 生成离线包..."
        cd "${PROJECT_DIR}/web"

        # 生成所有依赖的打包列表
        npm pack --dry-run 2>/dev/null | head -5 || true

        # 使用 npm cache 方式
        npm ci --prefer-offline --no-audit --no-fund 2>&1 | tail -3 || log_warn "npm ci 失败，跳过"

        # 复制 node_modules 作为离线缓存备选
        if [ -d "node_modules" ]; then
            log_info "打包 node_modules 为离线缓存..."
            cd "${PROJECT_DIR}"
            tar -czf "${NPM_DIR}/node_modules.tar.gz" \
                -C web node_modules \
                --exclude="node_modules/.cache" \
                2>/dev/null || log_warn "node_modules 打包失败"
            log_ok "node_modules 缓存: $(du -h "${NPM_DIR}/node_modules.tar.gz" | cut -f1)"
        fi

        # 生成 package-lock.json 副本
        cp web/package-lock.json "${NPM_DIR}/" 2>/dev/null || true
        cp web/package.json "${NPM_DIR}/" 2>/dev/null || true
    else
        log_warn "web/package.json 不存在，跳过 npm 缓存"
    fi

    log_ok "npm 缓存准备完成"
}

# ═══════════════════════════════════════════════════════════════
# 步骤 4: Maven 依赖离线缓存
# ═══════════════════════════════════════════════════════════════
cache_maven_deps() {
    log_step "步骤 4: Maven 依赖离线缓存"

    MAVEN_DIR="${OUTPUT_DIR}/maven-repo"
    mkdir -p "${MAVEN_DIR}"

    if [ -f "${PROJECT_DIR}/spring-api/pom.xml" ]; then
        log_info "缓存 Maven 依赖..."
        cd "${PROJECT_DIR}/spring-api"
        mvn dependency:go-offline \
            -Dmaven.repo.local="${MAVEN_DIR}/repository" \
            -q 2>&1 | tail -5 || log_warn "Maven 离线缓存失败（需要 Maven 和 JDK）"

        local count
        count=$(find "${MAVEN_DIR}/repository" -name "*.jar" 2>/dev/null | wc -l)
        log_ok "Maven 依赖缓存: ${count} 个 jar"
    else
        log_warn "spring-api/pom.xml 不存在，跳过 Maven 缓存"
    fi
}

# ═══════════════════════════════════════════════════════════════
# 步骤 5: 外部扫描工具下载
# ═══════════════════════════════════════════════════════════════
download_tools() {
    log_step "步骤 5: 外部扫描工具下载"

    TOOLS_DIR="${OUTPUT_DIR}/tools"
    mkdir -p "${TOOLS_DIR}"

    # 版本唯一来源：Dockerfile 的 ARG。历史上这里写死过 0.63.0 / 2.0.1，
    # 结果离线包里装的是与镜像不一致的旧版本（详见 .project/reviews/engine-version-consistency-2026-09-23.md）。
    local trivy_version osv_version
    trivy_version="$(sed -n 's/^ARG TRIVY_VERSION=//p' "${PROJECT_DIR}/Dockerfile" | head -1 | tr -d '\r')"
    osv_version="$(sed -n 's/^ARG OSV_SCANNER_VERSION=//p' "${PROJECT_DIR}/Dockerfile" | head -1 | tr -d '\r')"
    if [ -z "${trivy_version}" ] || [ -z "${osv_version}" ]; then
        log_warn "未能从 Dockerfile 读出 TRIVY_VERSION/OSV_SCANNER_VERSION，跳过外部工具下载"
        return 0
    fi

    # OpenSCA CLI — 从现有 macOS 二进制判断版本，尝试下载 Linux 版
    log_info "下载 OpenSCA CLI (Linux amd64)..."
    curl -fsSL --connect-timeout 10 \
        "https://github.com/opensca/opensca-cli/releases/latest/download/opensca-cli_linux_amd64.tar.gz" \
        -o "${TOOLS_DIR}/opensca-cli_linux_amd64.tar.gz" 2>/dev/null && \
        log_ok "OpenSCA CLI 下载完成" || \
        log_warn "OpenSCA CLI 下载失败（GitHub 不可达或 Release 不存在）"

    # Trivy（优先本机官方镜像抽二进制：稳；失败再回退 release 包）
    log_info "准备 Trivy ${trivy_version} (Linux amd64)..."
    trivy_image="public.ecr.aws/aquasecurity/trivy:${trivy_version}"
    if docker image inspect "${trivy_image}" >/dev/null 2>&1 \
        || docker pull "${trivy_image}" >/dev/null 2>&1; then
        docker rm -f opensca-trivy-extract >/dev/null 2>&1 || true
        if docker create --name opensca-trivy-extract "${trivy_image}" >/dev/null 2>&1 \
            && docker cp opensca-trivy-extract:/usr/local/bin/trivy \
                 "${TOOLS_DIR}/trivy_linux_amd64" >/dev/null 2>&1; then
            chmod +x "${TOOLS_DIR}/trivy_linux_amd64"
            log_ok "Trivy 二进制已从 ${trivy_image} 抽出"
        else
            log_warn "从 ${trivy_image} 抽二进制失败，回退 release 包"
        fi
        docker rm -f opensca-trivy-extract >/dev/null 2>&1 || true
    fi
    if [ ! -f "${TOOLS_DIR}/trivy_linux_amd64" ]; then
        curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 10 \
            "https://github.com/aquasecurity/trivy/releases/download/v${trivy_version}/trivy_${trivy_version}_Linux-64bit.tar.gz" \
            -o "${TOOLS_DIR}/trivy_${trivy_version}_Linux-64bit.tar.gz" 2>/dev/null && \
            log_ok "Trivy release 包下载完成" || \
            log_warn "Trivy 下载失败"
    fi

    # OSV-Scanner（优先复用 prebuilt/ 本地预置件，其次历史根目录文件，最后联网下载）
    log_info "准备 OSV-Scanner ${osv_version} (Linux amd64)..."
    osv_local=""
    for cand in "${PROJECT_DIR}/prebuilt/osv-scanner_linux_amd64" "${PROJECT_DIR}/osv-scanner_linux_amd64"; do
        if [ -f "$cand" ] \
            && [ "$(head -c 20 "$cand" 2>/dev/null)" != "version https://git-l" ]; then
            osv_local="$cand"
            break
        fi
    done
    if [ -n "$osv_local" ]; then
        cp "$osv_local" "${TOOLS_DIR}/osv-scanner_linux_amd64"
        log_ok "OSV-Scanner 已复用本地预置件（${osv_local}）"
    else
        curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 10 \
            "https://github.com/google/osv-scanner/releases/download/v${osv_version}/osv-scanner_linux_amd64" \
            -o "${TOOLS_DIR}/osv-scanner_linux_amd64" 2>/dev/null && \
            chmod +x "${TOOLS_DIR}/osv-scanner_linux_amd64" && \
            log_ok "OSV-Scanner 下载完成" || \
            log_warn "OSV-Scanner 下载失败"
    fi

    log_ok "工具下载完成，详见 ${TOOLS_DIR}"
}

# ═══════════════════════════════════════════════════════════════
# 步骤 6: 生成部署脚本和 README
# ═══════════════════════════════════════════════════════════════
generate_deployment_scripts() {
    log_step "步骤 6: 生成部署脚本"

    # 生成离线部署主脚本
    cat > "${OUTPUT_DIR}/deploy-offline.sh" << 'SCRIPT'
#!/bin/bash
# OpenSCA 离线部署脚本
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "========================================="
echo "OpenSCA 离线部署"
echo "========================================="

# 1. 加载 Docker 镜像
echo "[1/5] 加载 Docker 镜像..."
if [ -f "${SCRIPT_DIR}/docker-images/load-images.sh" ]; then
    bash "${SCRIPT_DIR}/docker-images/load-images.sh"
else
    echo "  Docker 镜像包不存在，跳过"
fi

# 2. 安装 Python 依赖
echo "[2/5] 安装 Python 依赖..."
if [ -f "${SCRIPT_DIR}/python-packages/install-python-deps.sh" ]; then
    bash "${SCRIPT_DIR}/python-packages/install-python-deps.sh"
fi

# 3. 安装 npm 依赖
echo "[3/5] 解压 npm node_modules..."
if [ -f "${SCRIPT_DIR}/npm-cache/node_modules.tar.gz" ]; then
    tar -xzf "${SCRIPT_DIR}/npm-cache/node_modules.tar.gz" -C "${PROJECT_DIR}/web/"
    echo "  node_modules 已解压"
fi

# 4. 拷贝 Maven 缓存
echo "[4/5] 拷贝 Maven 缓存..."
if [ -d "${SCRIPT_DIR}/maven-repo/repository" ]; then
    mkdir -p ~/.m2/
    cp -r "${SCRIPT_DIR}/maven-repo/repository" ~/.m2/
    echo "  Maven 缓存已安装"
fi

# 5. 构建并启动
echo "[5/5] 构建并启动服务..."
cd "${PROJECT_DIR}"
docker compose build --no-cache 2>&1 | tail -5
docker compose up -d

echo ""
echo "========================================="
echo "部署完成！"
echo "  Web 前端:  http://localhost:80"
echo "  API 文档:  http://localhost:8000/docs"
echo "========================================="
SCRIPT
    chmod +x "${OUTPUT_DIR}/deploy-offline.sh"

    # 生成 README
    cat > "${OUTPUT_DIR}/README.md" << 'EOF'
# OpenSCA 离线部署包

## 目录结构

```
offline-deployment/
├── docker-images/           # Docker 镜像 tar 包
│   ├── load-images.sh       #   镜像加载脚本
│   ├── mysql_8.4.tar
│   ├── redis_7-alpine.tar
│   └── ...
├── python-packages/         # Python pip wheel 包
│   ├── requirements.txt     #   依赖列表
│   ├── packages/            #   .whl 文件
│   └── install-python-deps.sh
├── npm-cache/               # npm 离线缓存
├── maven-repo/              # Maven 仓库缓存
├── tools/                   # 外部扫描 CLI 工具
├── deploy-offline.sh        # 一键部署脚本
└── README.md                # 本文件
```

## 使用方式

```bash
# 1. 将整个 offline-deployment/ 拷贝到目标离线服务器

# 2. 运行一键部署
cd offline-deployment
bash deploy-offline.sh
```

> 注意：`docker-images/load-images.sh` 需要 root 权限执行。
EOF

    log_ok "部署脚本已生成: ${OUTPUT_DIR}/deploy-offline.sh"
}

# ═══════════════════════════════════════════════════════════════
# 主流程
# ═══════════════════════════════════════════════════════════════
main() {
    echo ""
    echo -e "\033[32m============================================\033[0m"
    echo -e "\033[32m  OpenSCA 离线部署包准备脚本\033[0m"
    echo -e "\033[32m  输出目录: ${OUTPUT_DIR}\033[0m"
    echo -e "\033[32m============================================\033[0m"
    echo ""

    # 检查 Docker
    if ! command -v docker &>/dev/null; then
        log_warn "Docker 未安装，将跳过 Docker 镜像步骤"
    fi

    pull_and_save_images
    download_python_wheels
    cache_npm_deps
    cache_maven_deps
    download_tools
    generate_deployment_scripts

    echo ""
    echo -e "\033[32m============================================\033[0m"
    echo -e "\033[32m  离线部署包准备完成！\033[0m"
    echo -e "\033[32m  路径: ${OUTPUT_DIR}\033[0m"
    echo -e "\033[32m  大小:\033[0m"
    du -sh "${OUTPUT_DIR}" 2>/dev/null || true
    echo -e "\033[32m============================================\033[0m"
}

main "$@"
