#!/bin/bash
# ==============================================================
# OpenSCA 信创环境一键安装脚本
#
# 支持：麒麟 V10 / 统信 UOS / openEuler / 其他 ARM64 Linux
# CPU 架构：ARM64 (aarch64)
# 依赖：Docker 19.03+（脚本自动检测/提示安装）
# ==============================================================

set -e

# ── 颜色定义 ──
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# ── 配置 ──
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
ENV_FILE="$PROJECT_DIR/.env"
COMPOSE_FILE="$PROJECT_DIR/docker-compose.yml"
# 凭据生成：优先 openssl，其次 python3，最后 /dev/urandom（都是 32+ 字节随机）
gen_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import secrets;print(secrets.token_urlsafe(32))'
    else
        head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

# ── 辅助函数 ──
log_info()  { echo -e "${BLUE}[INFO]${NC} $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}   $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step()  { echo -e "\n${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"; echo -e "${GREEN}  ➤ $1${NC}"; echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"; }

# ── 1. 环境检测 ──
detect_environment() {
    log_step "检测系统环境"

    # CPU 架构
    ARCH=$(uname -m)
    log_info "CPU 架构: $ARCH"
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
        log_ok "ARM64 架构 ✓"
    elif [ "$ARCH" = "x86_64" ] || [ "$ARCH" = "amd64" ]; then
        log_warn "当前为 x86_64 架构，信创环境通常为 ARM64"
        log_info "脚本将继续执行，使用 amd64 平台"
    else
        log_warn "未知架构: $ARCH，将尝试默认配置"
    fi

    # 操作系统
    if [ -f /etc/os-release ]; then
        OS_NAME=$(grep PRETTY_NAME /etc/os-release | cut -d= -f2 | tr -d '"')
        log_info "操作系统: $OS_NAME"
    elif [ -f /etc/kylin-release ]; then
        OS_NAME=$(cat /etc/kylin-release)
        log_info "操作系统: $OS_NAME"
    else
        OS_NAME="Unknown"
        log_warn "无法识别操作系统"
    fi

    # 验证是否为信创系统
    case "$OS_NAME" in
        *Kylin*|*麒麟*|*UOS*|*统信*|*openEuler*|*华为*)
            log_ok "信创系统 ✓"
            ;;
        *)
            log_warn "未识别为常见信创系统，继续执行"
            ;;
    esac
}

# ── 2. Docker 检测 ──
check_docker() {
    log_step "检测 Docker 环境"

    if command -v docker &> /dev/null; then
        DOCKER_VERSION=$(docker --version 2>/dev/null)
        log_ok "Docker 已安装: $DOCKER_VERSION"
    else
        log_warn "Docker 未安装"
        log_info "正在安装 Docker..."
        install_docker
    fi

    # 检测 Docker 运行状态
    if docker info &> /dev/null; then
        log_ok "Docker 服务运行中 ✓"
    else
        log_error "Docker 服务未运行"
        log_info "尝试启动 Docker..."
        sudo systemctl start docker 2>/dev/null || {
            log_error "无法启动 Docker，请手动执行: sudo systemctl start docker"
            exit 1
        }
    fi

    # 检测 Docker Compose
    if docker compose version &> /dev/null; then
        COMPOSE_VERSION=$(docker compose version)
        log_ok "Docker Compose 已安装: $COMPOSE_VERSION"
    elif command -v docker-compose &> /dev/null; then
        COMPOSE_VERSION=$(docker-compose --version)
        log_ok "docker-compose 已安装: $COMPOSE_VERSION"
        log_warn "建议升级到 docker compose v2 (Docker 24.0+)"
    else
        log_error "Docker Compose 未安装"
        exit 1
    fi

    # 检测 Docker Buildx
    if docker buildx version &> /dev/null; then
        log_ok "Docker Buildx 可用 ✓"
    else
        log_warn "Docker Buildx 不可用，创建默认 builder"
        docker buildx create --name multiarch --driver docker-container --use 2>/dev/null || true
    fi
}

install_docker() {
    log_info "尝试通过官方脚本安装 Docker..."
    
    # 根据操作系统选择安装方式
    if command -v apt &> /dev/null; then
        # Debian/Ubuntu 系（含 UOS）
        sudo apt update
        sudo apt install -y docker.io docker-compose-v2
    elif command -v yum &> /dev/null; then
        # RHEL/CentOS 系（含麒麟）
        sudo yum install -y yum-utils
        sudo yum-config-manager --add-repo https://mirrors.huaweicloud.com/docker-ce/linux/rhel/docker-ce.repo
        sudo yum install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
    else
        log_error "不支持的包管理器，请手动安装 Docker"
        log_info "参考: https://docs.docker.com/engine/install/"
        exit 1
    fi

    sudo systemctl enable docker
    sudo systemctl start docker
    log_ok "Docker 安装完成 ✓"
}

# ── 3. 配置生成 ──
generate_config() {
    log_step "生成部署配置"

    # 平台：Compose 读的是 DOCKER_DEFAULT_PLATFORM。
    # 历史 bug：这里只写了 PLATFORM=，compose 里没有任何消费者，等于没设。
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
        PLATFORM="linux/arm64"
    else
        PLATFORM="linux/amd64"
    fi

    # 凭据：允许外部注入（同名环境变量优先），否则现场生成强随机值。
    # 为什么不再写死：这些值会长期留在 .env 里，弱口令等于把数据库和内部令牌一起送人。
    MYSQL_ROOT_PASSWORD="${MYSQL_ROOT_PASSWORD:-$(gen_secret)}"
    MYSQL_PASSWORD="${MYSQL_PASSWORD:-$(gen_secret)}"
    MINIO_ROOT_PASSWORD="${MINIO_ROOT_PASSWORD:-$(gen_secret)}"
    OPENSCA_ADMIN_PASSWORD="${OPENSCA_ADMIN_PASSWORD:-$(gen_secret)}"
    OPENSCA_JWT_SECRET="${OPENSCA_JWT_SECRET:-$(gen_secret)}"
    OPENSCA_INTERNAL_TOKEN="${OPENSCA_INTERNAL_TOKEN:-$(gen_secret)}"
    RULEHUB_ADMIN_TOKEN="${RULEHUB_ADMIN_TOKEN:-$(gen_secret)}"
    RULEHUB_READER_TOKEN="${RULEHUB_READER_TOKEN:-$(gen_secret)}"

    log_info "创建 .env 配置文件（权限 600）..."
    # umask 让文件一创建就是 600：凭据文件不该被同机其它用户读到
    ( umask 177; cat > "$ENV_FILE" << EOF
# OpenSCA 信创部署配置（自动生成于 $(date '+%Y-%m-%d %H:%M:%S')）
# 以下凭据全部随机生成；如需更换请改本文件后 docker compose up -d 重启。

DOCKER_DEFAULT_PLATFORM=${PLATFORM}

# 数据库：平台用 MySQL 8.4（历史脚本误写成 PostgreSQL 变量，导致 compose 直接拒绝启动）
MYSQL_ROOT_PASSWORD=${MYSQL_ROOT_PASSWORD}
MYSQL_PASSWORD=${MYSQL_PASSWORD}
MYSQL_DATABASE=opensca
MYSQL_USER=opensca

# 对象存储
MINIO_ROOT_PASSWORD=${MINIO_ROOT_PASSWORD}

# 平台凭据（服务间回调与 JWT 签发，compose 侧均为 fail-closed 必填）
OPENSCA_JWT_SECRET=${OPENSCA_JWT_SECRET}
OPENSCA_INTERNAL_TOKEN=${OPENSCA_INTERNAL_TOKEN}
OPENSCA_ADMIN_PASSWORD=${OPENSCA_ADMIN_PASSWORD}

# RuleHub 规则库（admin 管发布 / scanner 只读，均必填）
RULEHUB_ADMIN_TOKEN=${RULEHUB_ADMIN_TOKEN}
RULEHUB_READER_TOKEN=${RULEHUB_READER_TOKEN}

LOG_LEVEL=INFO
EOF
    )
    chmod 600 "$ENV_FILE" 2>/dev/null || true

    log_ok ".env 已生成: $ENV_FILE"
    log_warn "管理员初始口令（登录后请立即修改）: ${OPENSCA_ADMIN_PASSWORD}"
}

# ── 4. 镜像拉取 ──
pull_images() {
    log_step "拉取基础镜像"

    # 与 docker-compose.yml 实际使用的镜像保持一致（此前拉的是 postgres，白拉还漏了 mysql）
    MYSQL_IMAGE="${MYSQL_IMAGE:-public.ecr.aws/docker/library/mysql:8.4}"
    REDIS_IMAGE="${REDIS_IMAGE:-public.ecr.aws/docker/library/redis:7-alpine}"
    MINIO_IMAGE="${MINIO_IMAGE:-quay.io/minio/minio:RELEASE.2024-12-18T13-15-44Z}"
    NGINX_IMAGE="${NGINX_IMAGE:-public.ecr.aws/docker/library/nginx:1.27-alpine}"

    log_info "将拉取："
    echo "  - $MYSQL_IMAGE"
    echo "  - $REDIS_IMAGE"
    echo "  - $MINIO_IMAGE"
    echo "  - $NGINX_IMAGE"
    echo ""

    docker pull "$MYSQL_IMAGE" & MYSQL_PID=$!
    docker pull "$REDIS_IMAGE" & REDIS_PID=$!
    docker pull "$MINIO_IMAGE" & MINIO_PID=$!
    docker pull "$NGINX_IMAGE" & NGINX_PID=$!

    wait $MYSQL_PID && log_ok "mysql ✓" || log_warn "mysql 拉取失败"
    wait $REDIS_PID && log_ok "redis ✓" || log_warn "redis 拉取失败"
    wait $MINIO_PID && log_ok "minio ✓" || log_warn "minio 拉取失败"
    wait $NGINX_PID && log_ok "nginx ✓" || log_warn "nginx 拉取失败"
}

# ── 5. 构建与启动 ──
build_and_start() {
    log_step "构建并启动服务"

    cd "$PROJECT_DIR"

    # 构建镜像
    log_info "构建 OpenSCA 镜像（此步骤可能需要 5-10 分钟）..."
    docker compose build --no-cache api worker beat 2>&1 | tail -5
    log_ok "镜像构建完成 ✓"

    # 启动服务
    log_info "启动所有服务..."
    docker compose up -d
    log_ok "服务已启动 ✓"

    # 等待服务就绪
    log_info "等待服务就绪..."
    sleep 10

    # 健康检查
    max_retries=30
    counter=0
    while [ $counter -lt $max_retries ]; do
        if curl -s http://localhost:8000/api/health 2>/dev/null | grep -q '"status":"ok"'; then
            log_ok "API 服务已就绪 ✓"
            break
        fi
        counter=$((counter + 1))
        sleep 2
    done
    if [ $counter -eq $max_retries ]; then
        log_warn "API 服务启动超时，请检查日志: docker compose logs api"
    fi
}

# ── 6. 验证 ──
verify_deployment() {
    log_step "验证部署"

    echo ""
    echo -e "${GREEN}━━━ 服务状态 ━━━${NC}"
    docker compose ps

    echo ""
    echo -e "${GREEN}━━━ API 健康检查 ━━━${NC}"
    curl -s http://localhost:8000/api/health | python3 -m json.tool 2>/dev/null || curl -s http://localhost:8000/api/health

    echo ""
    echo -e "${GREEN}━━━ 服务端口 ━━━${NC}"
    echo "  Web 前端:  http://localhost:80"
    echo "  API 服务:  http://localhost:8000"
    echo "  API 文档:  http://localhost:8000/docs"
    echo "  MinIO 控制台: http://localhost:9001"
}

# ── 主流程 ──
main() {
    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  OpenSCA 信创环境一键安装脚本${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""

    # 检查 root 权限
    if [ "$EUID" -ne 0 ]; then
        log_warn "建议以 root 或 sudo 权限运行此脚本"
        echo ""
    fi

    detect_environment
    check_docker
    generate_config
    pull_images
    build_and_start
    verify_deployment

    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  安装完成！${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    echo "  凭据已随机生成并写入（权限 600），请妥善保管:"
    echo "    $ENV_FILE"
    echo ""
    echo "  查看服务日志:"
    echo "    docker compose logs -f"
    echo ""
}

main "$@"