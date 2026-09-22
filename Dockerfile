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
# 全局构建参数：必须在第一个 FROM 之前声明，否则 FROM 里引用不到（会直接报 invalid reference format）
ARG TRIVY_VERSION=0.74.0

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

# 可选：慢网络/内网环境指定软件源（默认空 = 保持官方源，不改变默认行为）
# 用法：docker compose build --build-arg APT_MIRROR=mirrors.aliyun.com \
#                            --build-arg PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/
ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""
# 安装构建工具（APT_MIRROR 非空时先切换 Debian 源）
RUN set -eux; \
    if [ -n "${APT_MIRROR}" ]; then \
      sed -i "s|deb.debian.org|${APT_MIRROR}|g; s|security.debian.org|${APT_MIRROR}|g" \
        /etc/apt/sources.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true; \
    fi; \
    apt-get update && apt-get install -y --no-install-recommends gcc \
    && rm -rf /var/lib/apt/lists/*

# 利用 BuildKit 缓存加速 pip 安装
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} --upgrade pip setuptools wheel build

# 复制项目元数据并构建 wheel
COPY opensca_scanner/pyproject.toml ./
# 依赖锁定文件（由镜像内 pip freeze 生成，见文件头注释），用于可复现构建
COPY constraints.txt /app/constraints.txt
COPY opensca_scanner/opensca_scanner/ ./opensca_scanner/
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m build --wheel

# 将 wheel 安装到独立目录
# 依赖版本锁定：默认使用仓库内 constraints.txt（由镜像内 pip freeze 生成）；
# 需要临时不锁定时传 --build-arg PIP_CONSTRAINTS= 即可
ARG PIP_CONSTRAINTS="/app/constraints.txt"
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --no-cache-dir --target=/app/deps \
      ${PIP_CONSTRAINTS:+--constraint "${PIP_CONSTRAINTS}"} \
      ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} \
      "$(ls dist/*.whl)[postgres]"
# 可选：本地微调（模型管理）所需的训练依赖（CPU 版 torch + transformers/datasets 等）。
# 默认关闭以保持生产镜像精简（开启约 +1GB；训练很吃 CPU/内存，建议在 GPU 环境跑）。
ARG INSTALL_TRAINING_DEPS=false
RUN --mount=type=cache,target=/root/.cache/pip \
    set -eux; \
    if [ "${INSTALL_TRAINING_DEPS}" != "true" ]; then \
      echo "Skipping training deps; set INSTALL_TRAINING_DEPS=true to enable local fine-tuning."; \
      exit 0; \
    fi; \
    pip install --no-cache-dir --target=/app/deps \
      ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} \
      # onnxscript：torch ≥2.6 的 torch.onnx.export 强依赖（否则报 No module named 'onnxscript'）
      --extra-index-url https://download.pytorch.org/whl/cpu \
      torch transformers datasets accelerate scikit-learn onnx onnxruntime onnxscript


# ──── 第三阶段：运行时镜像 ────────────────────────────────
# ──── 只用于提取 trivy 二进制的辅助阶段（不进入最终镜像） ────
# 为什么不用 GitHub Release 下载：官方 install.sh 是去 releases/download 取 tar.gz，
# 部分网络下 trivy 的发布包直接 404（本项目当前环境实测），构建必然失败；
# 官方镜像走 registry，可达性更稳且版本同样固定。
FROM public.ecr.aws/aquasecurity/trivy:${TRIVY_VERSION} AS trivy-bin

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
ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""

RUN set -eux; \
    if [ -n "${APT_MIRROR}" ]; then \
      sed -i "s|deb.debian.org|${APT_MIRROR}|g; s|security.debian.org|${APT_MIRROR}|g" \
        /etc/apt/sources.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true; \
    fi; \
    apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    tar \
    gzip \
    tini \
    && rm -rf /var/lib/apt/lists/*

# ── 运行时依赖 ──
# 依赖集合以 pyproject.toml 为唯一来源：构建期阶段已把 wheel（含 postgres extra）
# 及其依赖装入 /app/deps，并在下方 COPY 进 site-packages。
# 此处不再单独 pip install，避免出现"未锁版本的第二份依赖清单"（审计 P2-9）。

# ── 安装常用外部扫描 CLI（可通过 Compose 环境变量覆盖路径） ──
ARG TARGETARCH
ARG TRIVY_VERSION=0.74.0
ARG OSV_SCANNER_VERSION=2.6.0
ARG INSTALL_SCANNER_TOOLS=false
# trivy 二进制来自 trivy-bin 阶段（见上方说明）；关掉开关时会在下面的 RUN 里删掉
COPY --from=trivy-bin /usr/local/bin/trivy /opt/opensca/trivy-bin/trivy
# 可选本地预置 osv-scanner：网络受限环境（如构建机直连 GitHub 被 reset）可把
# osv-scanner_linux_${TARGETARCH} 放进构建上下文根目录，构建时优先 COPY、跳过下载。
COPY osv-scanner_linux_amd64 /opt/opensca/osv-scanner-prebuilt
RUN set -eux; \
    if [ "${INSTALL_SCANNER_TOOLS}" != "true" ]; then \
      echo "Skipping bundled scanner tools; set INSTALL_SCANNER_TOOLS=true for production scanner image builds."; \
      rm -rf /opt/opensca/trivy-bin; \
      exit 0; \
    fi; \
    mv /opt/opensca/trivy-bin/trivy /usr/local/bin/trivy; \
    rmdir /opt/opensca/trivy-bin; \
    case "${TARGETARCH:-amd64}" in \
      amd64) osv_arch="amd64" ;; \
      arm64) osv_arch="arm64" ;; \
      *) echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    pip install --no-cache-dir ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} semgrep \
      zizmor depreach "appthreat-vulnerability-db>=6.0,<7.0" guarddog; \
    if [ -f "/opt/opensca/osv-scanner-prebuilt" ]; then \
      echo "Using prebuilt osv-scanner from build context"; \
      mv /opt/opensca/osv-scanner-prebuilt /usr/local/bin/osv-scanner; \
      chmod +x /usr/local/bin/osv-scanner; \
    else \
      curl -fsSL --retry 3 --retry-delay 2 -o /usr/local/bin/osv-scanner \
        "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${osv_arch}"; \
      chmod +x /usr/local/bin/osv-scanner; \
    fi; \
    # Zizmor pip 包的 console_script 装在 user site，需要放到 PATH
    cp /app/.local/bin/zizmor /usr/local/bin/zizmor 2>/dev/null || true; \
    chmod +x /usr/local/bin/trivy /usr/local/bin/osv-scanner /usr/local/bin/zizmor; \
    # GuardDog 运行时需要可写的 top-packages cache 目录（运行时用户是 opensca）；
    # 并把 TOP-PACKAGES 缓存时间戳设为远期，避免离线/内网环境启动时联网刷新失败
    chmod -R a+rwX /usr/local/lib/python3.13/site-packages/guarddog/analyzer/metadata/resources/; \
    python3 -c "import glob,json; [json.dump({**json.load(open(f)), 'downloaded_timestamp': 2**31}, open(f,'w')) for f in glob.glob('/usr/local/lib/python3.13/site-packages/guarddog/analyzer/metadata/resources/top_*.json')]"; \
    # DepReach 运行时需要可写的 vdb/cache 目录（容器运行时用户是 opensca）
    mkdir -p /app/.cache /app/.vdb; \
    trivy --version; \
    semgrep --version; \
    osv-scanner --version; \
    zizmor --version; \
    guarddog --version; \
    python3 -c "import depreach; print('depreach module OK')"
# Jelly CLI 包装器（pip jelly 是向量库，与 JS/TS 扫描无关，自建薄壳）
COPY docker/cli/jelly-wrapper.py /usr/local/bin/jelly
RUN chmod +x /usr/local/bin/jelly && jelly --version

# ── 复制构建产物 ──
COPY --from=python-builder /app/deps /usr/local/lib/python3.13/site-packages/
# pip --target 会把控制台脚本（uvicorn/celery/opensca-scanner）放在 <target>/bin，
# 不在默认 PATH 上；显式加入 PATH，否则容器 CMD/worker 会 "exec uvicorn failed"
ENV PATH="/usr/local/lib/python3.13/site-packages/bin:${PATH}"
COPY --from=web-builder  /app/dist          /app/web/dist

# ── 复制应用代码 ──
COPY opensca_scanner/opensca_scanner/  /app/opensca_scanner/
COPY config.json                       /app/
COPY VERSION                           /app/
COPY docker/cli/opensca-cli            /opt/opensca/bin/opensca-cli
# 确保入口脚本可执行
COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# ── 设置工作目录和权限 ──
WORKDIR /app
RUN chmod +x /opt/opensca/bin/opensca-cli 2>/dev/null || true \
    && chown -R opensca:opensca /app /opt/opensca

# ── 暴露端口 ──
EXPOSE 8000

# ── 健康检查 ──
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8000/api/health || exit 1

# ── 切换到非 root 用户 ──
USER opensca

# ── 默认启动 ──
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["python", "-m", "uvicorn", "opensca_scanner.service.fastapi_app:app", "--host", "0.0.0.0", "--port", "8000"]