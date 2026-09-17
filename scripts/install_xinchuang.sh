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
DEFAULT_PG_PASSWORD="opensca_secret_2026"
DEFAULT_JWT_SECRET="opensca-jwt-secret-$(date +%s)"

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

    # 确定平台
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
        PLATFORM="linux/arm64"
    else
        PLATFORM="linux/amd64"
    fi

    # 生成 JWT 密钥
    JWT_SECRET="${DEFAULT_JWT_SECRET}"

    # 写入 .env 文件
    log_info "创建 .env 配置文件..."
    cat > "$ENV_FILE" << EOF
# OpenSCA 信创部署配置
# 自动生成于 $(date '+%Y-%m-%d %H:%M:%S')

# 平台架构（信创 ARM64 请设为 linux/arm64）
PLATFORM=${PLATFORM}

# PostgreSQL 密码
POSTGRES_PASSWORD=${DEFAULT_PG_PASSWORD}

# JWT 签名密钥（生产环境请修改为强密码）
OPENSCA_JWT_SECRET=${JWT_SECRET}

# 日志级别
LOG_LEVEL=INFO
EOF

    log_ok ".env 文件已生成: $ENV_FILE"
    log_info "请务必修改 OPENSCA_JWT_SECRET 为强密码！"
}

# ── 4. 镜像拉取 ──
pull_images() {
    log_step "拉取 Docker 镜像"

    log_info "此步骤将拉取以下镜像："
    echo "  - postgres:16-alpine"
    echo "  - redis:7-alpine"
    echo "  - minio/minio:latest"
    echo "  - nginx:1.27-alpine"
    echo ""

    # 并行拉取镜像
    docker pull postgres:16-alpine &
    POSTGRES_PID=$!
    docker pull redis:7-alpine &
    REDIS_PID=$!
    docker pull minio/minio:latest &
    MINIO_PID=$!
    docker pull nginx:1.27-alpine &
    NGINX_PID=$!

    # 等待所有拉取完成
    wait $POSTGRES_PID && log_ok "postgres:16-alpine ✓" || log_warn "postgres 拉取失败"
    wait $REDIS_PID && log_ok "redis:7-alpine ✓" || log_warn "redis 拉取失败"
    wait $MINIO_PID && log_ok "minio/minio ✓" || log_warn "minio 拉取失败"
    wait $NGINX_PID && log_ok "nginx:1.27-alpine ✓" || log_warn "nginx 拉取失败"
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
    echo "  请修改 .env 中的 JWT 密钥:"
    echo "    vi $ENV_FILE"
    echo ""
    echo "  查看服务日志:"
    echo "    docker compose logs -f"
    echo ""
}

main "$@"