# ═══════════════════════════════════════════════════════════
# OpenSCA Scanner — 生产级多阶段 Dockerfile
# ═══════════════════════════════════════════════════════════
#
# 技术栈: FastAPI (Python 3.13) + Celery + PostgreSQL + Redis
#
# 构建:
#   docker build -t opensca-scanner:latest .
#
# 多架构构建（amd64 + arm64）:
#   docker buildx create --name multiarch --driver docker-container --use
#   docker buildx build --platform linux/amd64,linux/arm64 -t opensca-scanner:latest .
#
# 运行（单服务）:
#   docker run -d -p 8000:8000 \
#     -e DATABASE_URL=postgresql://user:pass@host:5432/opensca \
#     -e OPENSCA_JWT_SECRET=your-secret \
#     opensca-scanner:latest
#
# 完整部署（推荐）:
#   docker compose up -d
#
# ═══════════════════════════════════════════════════════════

# ──── 第一阶段：构建前端 ──────────────────────────────────
FROM --platform=$BUILDPLATFORM public.ecr.aws/docker/library/node:22-alpine AS web-builder
WORKDIR /app

# 先复制锁文件，利用缓存加速
COPY web/package.json web/package-lock.json ./
RUN npm ci --legacy-peer-deps

# 再复制源码并构建
COPY web/ ./
RUN npm run build


# ──── 第二阶段：构建 Python 后端 ─────────────────────────
FROM --platform=$BUILDPLATFORM public.ecr.aws/docker/library/python:3.13-slim AS python-builder
WORKDIR /app

# 安装构建工具
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# 利用 BuildKit 缓存加速 pip 安装
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --upgrade pip setuptools wheel build

# 复制项目元数据并构建 wheel
COPY opensca_scanner/pyproject.toml ./
COPY opensca_scanner/opensca_scanner/ ./opensca_scanner/
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m build --wheel

# 将 wheel 安装到独立目录
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --no-cache-dir --target=/app/deps dist/*.whl


# ──── 第三阶段：运行时镜像 ────────────────────────────────
FROM public.ecr.aws/docker/library/python:3.13-slim AS runtime

# ── 元数据 ──
LABEL org.opencontainers.image.title="OpenSCA Scanner"
LABEL org.opencontainers.image.description="供应链安全评估引擎"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.vendor="OpenSCA"
LABEL org.opencontainers.image.created="unknown"
LABEL org.opencontainers.image.platforms="linux/amd64, linux/arm64"

# ── 安全：创建非 root 用户 ──
RUN groupadd -r opensca && useradd -r -g opensca -d /app -s /sbin/nologin opensca \
    && mkdir -p /app /app/output /app/data /app/opensca_scanner/rules \
    && chown -R opensca:opensca /app

# ── 安装系统运行时依赖（最小集） ──
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    tar \
    gzip \
    tini \
    && rm -rf /var/lib/apt/lists/*

# ── 安装 Python 运行时依赖 ──
RUN pip install --no-cache-dir \
    fastapi uvicorn[standard] jinja2 pyyaml httpx requests \
    pydantic pydantic-settings typer rich numpy redis \
    psycopg2-binary \
    celery minio python-multipart \
    && rm -rf /root/.cache/pip

# ── 安装常用外部扫描 CLI（可通过 Compose 环境变量覆盖路径） ──
ARG TARGETARCH
ARG TRIVY_VERSION=0.63.0
ARG OSV_SCANNER_VERSION=2.0.1
ARG INSTALL_SCANNER_TOOLS=false
RUN set -eux; \
    if [ "${INSTALL_SCANNER_TOOLS}" != "true" ]; then \
      echo "Skipping bundled scanner tools; set INSTALL_SCANNER_TOOLS=true for production scanner image builds."; \
      exit 0; \
    fi; \
    case "${TARGETARCH:-amd64}" in \
      amd64) osv_arch="amd64" ;; \
      arm64) osv_arch="arm64" ;; \
      *) echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    pip install --no-cache-dir semgrep; \
    curl -fsSL -o /tmp/install-trivy.sh https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh; \
    sh /tmp/install-trivy.sh -b /usr/local/bin "v${TRIVY_VERSION}"; \
    curl -fsSL -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${osv_arch}"; \
    chmod +x /usr/local/bin/trivy /usr/local/bin/osv-scanner; \
    trivy --version; \
    semgrep --version; \
    osv-scanner --version

# ── 复制构建产物 ──
COPY --from=python-builder /app/deps /usr/local/lib/python3.13/site-packages/
COPY --from=web-builder  /app/dist          /app/web/dist

# ── 复制应用代码 ──
COPY opensca_scanner/opensca_scanner/  /app/opensca_scanner/
COPY config.json                       /app/
COPY VERSION                           /app/
COPY docker/cli/opensca-cli            /opt/opensca/bin/opensca-cli

# ── 复制入口脚本 ──
COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# ── 设置工作目录和权限 ──
WORKDIR /app
RUN chmod +x /opt/opensca/bin/opensca-cli 2>/dev/null || true \
    && chown -R opensca:opensca /app /opt/opensca

# ── 暴露端口 ──
EXPOSE 8000

# ── 健康检查 ──
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# ── 切换到非 root 用户 ──
USER opensca

# ── 默认启动 ──
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["uvicorn", "opensca_scanner.service.fastapi_app:app", "--host", "0.0.0.0", "--port", "8000"]
