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

# AI 推理运行时（ONNX 优先：onnxruntime + transformers 的 tokenizer，**不拉 torch**）。
# 为什么默认装：「AI 恶意包检测」规则在缺依赖时每次推理都抛异常、被吞成 error，而界面上仍只显示
# 「0 条」——用户无法区分「没跑」与「没问题」（现场实测：容器内连 torch 都没有）。
# 为什么单独一行：与上一行同为一个 wheel 的 extras（依赖仍以 pyproject 为唯一来源、同样受
# constraints 锁定），只是为了不破坏「runtime 依赖必须显式带 [postgres]」这条既有契约。
# 不装 torch 是刻意的：推理只走 ONNX，torch 留给 INSTALL_TRAINING_DEPS（约 +1GB）。
ARG INSTALL_AI_RUNTIME=true
RUN --mount=type=cache,target=/root/.cache/pip \
    set -eux; \
    if [ "${INSTALL_AI_RUNTIME}" != "true" ]; then \
      echo "Skipping AI runtime deps; set INSTALL_AI_RUNTIME=true to enable AI malicious-package detection."; \
      exit 0; \
    fi; \
    pip install --no-cache-dir --target=/app/deps \
      ${PIP_CONSTRAINTS:+--constraint "${PIP_CONSTRAINTS}"} \
      ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} \
      "$(ls dist/*.whl)[ai]"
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


# ──── jelly：在 Node 阶段装好（预置件优先，否则从 npm 装）─────────────
# jelly 是 TypeScript 写的 Node 工具，需要 node>=22；python:3.13-slim 里没有 Node，
# 所以这里在 Node 阶段把它装成自包含目录（含 node 二进制），运行阶段一次 cp 就行。
FROM public.ecr.aws/docker/library/node:22-slim AS jelly-builder
ARG JELLY_VERSION=0.13.0
ARG BUILD_MODE=auto
RUN --mount=type=bind,source=prebuilt,target=/ctx \
    set -eux; \
    mkdir -p /opt/jelly/bin; \
    if [ "${BUILD_MODE}" = "offline" ] && [ ! -f "/ctx/jelly/package.json" ] && ! ls /ctx/jelly-*.tar.gz >/dev/null 2>&1; then \
      echo "BUILD_MODE=offline 但缺少 jelly 预置件（目录或 tar.gz）" >&2; exit 1; \
    fi; \
    if [ "${BUILD_MODE}" != "online" ] && [ -f "/ctx/jelly/package.json" ]; then \
      echo "Using prebuilt jelly from build context"; \
      cp -a /ctx/jelly/. /opt/jelly/; \
    elif ls /ctx/jelly-*.tar.gz >/dev/null 2>&1; then \
      # 入库（LFS）形态：单个 tar.gz，避免上万个小对象
      echo "Using prebuilt jelly archive from build context"; \
      tar -xzf /ctx/jelly-*.tar.gz -C /opt/jelly; \
    else \
      echo "No prebuilt jelly; installing @cs-au-dk/jelly@${JELLY_VERSION} from npm"; \
      cd /tmp; \
      npm pack "@cs-au-dk/jelly@${JELLY_VERSION}" >/dev/null; \
      tar -xzf cs-au-dk-jelly-*.tgz -C /opt/jelly --strip-components=1; \
      cd /opt/jelly; \
      npm install --omit=dev --no-audit --no-fund --no-package-lock; \
      rm -rf /tmp/*.tgz /root/.npm; \
    fi; \
    # 统一入口：两条路径都产出 /opt/jelly/bin/{jelly,node}（node 随包带上，运行阶段不用再装）
    cp "$(command -v node)" /opt/jelly/bin/node; \
    printf '#!/bin/sh\nexec /opt/jelly/bin/node /opt/jelly/lib/main.js "$@"\n' > /opt/jelly/bin/jelly; \
    chmod +x /opt/jelly/bin/jelly /opt/jelly/bin/node; \
    # 再给 /usr/local/bin 建个软链：不依赖 PATH，登录 shell / 显式路径调用也能找到
    ln -sf /opt/jelly/bin/jelly /usr/local/bin/jelly; \
    jelly_version="$(/opt/jelly/bin/jelly --version)"; \
    echo "jelly version: ${jelly_version}"; \
    test "${jelly_version}" = "${JELLY_VERSION}"

# ──── 第三阶段：运行时镜像 ────────────────────────────────
# trivy 二进制从哪来（2026-09-23 调整）：
#   原先有一个 `FROM public.ecr.aws/aquasecurity/trivy:<ver> AS trivy-bin` 阶段专门抽二进制，
#   好处是走 registry 比 GitHub Releases 稳。但只要 Dockerfile 里有这个 FROM，**离线/内网构建就必然失败**
#   （runtime 阶段一旦 COPY --from 该阶段，BuildKit 就必须拉那张镜像）。
#   现在改为与 osv-scanner 同一套约定：构建上下文预置件优先 → 联网下载兜底。
#   “从官方镜像抽二进制”这件事挪到有网环境做一次（产物落 prebuilt/）：
#     python scripts/verify-engine-versions.py --stage-prebuilt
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
    git \
    tini \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*
    # R-19：libgomp1 为 scancode-toolkit（extractcode_libarchive）运行时必需 ——
    # 此前仅运行期 apt 补装，容器重建即丢；并入构建路径才是唯一真相源

# ── 运行时依赖 ──
# 依赖集合以 pyproject.toml 为唯一来源：构建期阶段已把 wheel（含 postgres extra）
# 及其依赖装入 /app/deps，并在下方 COPY 进 site-packages。
# 此处不再单独 pip install，避免出现"未锁版本的第二份依赖清单"（审计 P2-9）。

# 扫描工具安装也要锁同一份 constraints：本阶段下面（联网分支）会从 PyPI 装
# semgrep/guarddog 等，它们的依赖传递闭包与主应用重叠（pydantic、protobuf、
# opentelemetry…）。不锁就会装出"新 pydantic-core + 旧 pydantic"的组合，等
# /app/deps COPY 进来覆盖 pydantic 后，在 HARDEN_PYTHON 的 import 自检里炸掉
# （pydantic 版本一致性 SystemError，多架构构建实测）。
ARG PIP_CONSTRAINTS="/app/constraints.txt"
COPY constraints.txt /app/constraints.txt

# ── PDF 报告导出（Playwright + Chromium）──
# PDFRenderer 走「HTML → Playwright → PDF」。此前运行镜像没装 Playwright，
# 标准报告选 PDF 只能进 failures（"当前环境未安装 Playwright"）。
# 为什么装在构建期而不是运行期补装：R-19 同因——运行期补装在容器重建时即丢，
# 构建路径才是唯一真相源。浏览器缓存在 /root/.cache/ms-playwright（root 用户），
# 随镜像固化；系统库用 --with-deps 经 apt 安装（构建机需可达 Debian 源，
# APT_MIRROR 已在上方替换为镜像源）。不走 constraints：playwright/greenlet/pyee
# 不在锁清单内，安装前已核对无版本交叉（constraints.txt 72 行无这三项）。
ARG INSTALL_PDF_DEPS=true
# Chromium 下载源：默认走 npmmirror（国内构建机实测 cdn.playwright.dev 限速明显，
# 150MB 级下载会挂到超时）；海外构建可用 --build-arg PLAYWRIGHT_DOWNLOAD_HOST= 覆盖回官方源。
ARG PLAYWRIGHT_DOWNLOAD_HOST="https://npmmirror.com/mirrors/playwright/"
# 浏览器装到 /opt/ms-playwright（中性路径）：装到 /root/.cache 会被 700 权限挡住——
# 运行进程是非 root，无法穿越 /root（实测 PDF 报 launch 失败，chmod 属临时手段不可进镜像）。
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN set -eux; \
    if [ "${INSTALL_PDF_DEPS}" != "true" ]; then \
      echo "Skipping PDF deps; set INSTALL_PDF_DEPS=true to enable PDF report export."; \
      exit 0; \
    fi; \
    export PLAYWRIGHT_DOWNLOAD_HOST="${PLAYWRIGHT_DOWNLOAD_HOST}"; \
    # playwright 自带的 driver node 依赖 libatomic.so.1，slim 基础镜像没有（实测构建在此失败 exit 127）；
    # 先补它，Chromium 的其余系统库由下方 --with-deps 经 apt 安装。
    apt-get update && apt-get install -y --no-install-recommends libatomic1 && \
    pip install --no-cache-dir \
      ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} \
      playwright && \
    python -m playwright install --with-deps chromium && \
    python -c "from playwright.sync_api import sync_playwright; print('playwright OK')"

# 运行时同样指向 /opt/ms-playwright（构建期已把浏览器装在这里，见上方 ENV）
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

# ── 安装常用外部扫描 CLI（可通过 Compose 环境变量覆盖路径） ──
ARG TARGETARCH
# 引擎版本固定值：**这里是唯一来源**（scripts/verify-engine-versions.py 会与本地源码仓库 tag 校核）
ARG TRIVY_VERSION=0.76.0
ARG OSV_SCANNER_VERSION=2.7.1
ARG SEMGREP_VERSION=1.185.0
ARG DEPREACH_VERSION=0.2.0
ARG GUARDDOG_VERSION=3.2.0
ARG ZIZMOR_VERSION=1.30.1
ARG JELLY_VERSION=0.13.0
# R-19：ScanCode 许可证深度引擎（独立 venv，避免与主应用依赖锁冲突）。
# 默认关闭（venv 约 731MB）；开启需构建机可达 PyPI 镜像（默认阿里源）。
# 开启后 compose 置 SCANNER_SCANCODE_PATH=/opt/scancode-venv/bin/scancode 即生效。
ARG INSTALL_SCANCODE=false
ARG SCANCODE_VERSION=32.5.0
ARG PIP_INDEX_MIRROR=https://mirrors.aliyun.com/pypi/simple/
# BUILD_MODE 决定外部引擎的获取方式（三档，互不冲突）：
#   auto   （默认）预置件优先 → 缺什么就联网拿什么；本机开发用这个
#   offline 必须用预置件，缺任何一个直接失败（避免“以为离线、实际偷联网”）
#   online  忽略预置件，强制走联网（用于验证联网路径 / CI 双模验证）
ARG BUILD_MODE=auto
ARG INSTALL_SCANNER_TOOLS=true
# 预置件（离线/内网构建用）：由 scripts/verify-engine-versions.py --stage-prebuilt 在**有网环境**产出，
# 这里用 BuildKit bind mount 在构建期挂载，**不写进镜像层**。
#   为什么不用 COPY：COPY 进去的预置件会永久留在镜像里（实测 prebuilt/ 层 316MB、osv-scanner 层 57.5MB），
#   后面就算在 RUN 里 rm 掉，层也不会变小——镜像白涨约 373MB。
# 可挂载内容（命名固定，<arch> 取 TARGETARCH）：
#   trivy_linux_<arch>          trivy 二进制（官方镜像 /usr/local/bin/trivy 的拷贝）
#   osv-scanner_linux_<arch>    osv-scanner 二进制（按架构的预置位置）
#   wheels/*.whl                semgrep/depreach/guarddog/zizmor 及其依赖的离线 wheel
# osv-scanner 预置件改为放在 prebuilt/osv-scanner_linux_<arch>（由 --stage-prebuilt 在有网环境生成，不入库）；
# 不再依赖仓库根目录的 Git LFS 二进制。预置件缺失时全部回退到联网获取，行为与改动前一致。
RUN --mount=type=bind,source=prebuilt,target=/opt/opensca/prebuilt \
    --mount=type=bind,from=jelly-builder,source=/opt/jelly,target=/opt/jelly-src \
    set -eux; \
    if [ "${INSTALL_SCANNER_TOOLS}" != "true" ]; then \
      echo "Skipping bundled scanner tools; set INSTALL_SCANNER_TOOLS=true for production scanner image builds."; \
      exit 0; \
    fi; \
    case "${BUILD_MODE}" in auto|offline|online) ;; \
      *) echo "Unsupported BUILD_MODE=${BUILD_MODE}" >&2; exit 1 ;; \
    esac; \
    case "${TARGETARCH:-amd64}" in \
      amd64) osv_arch="amd64"; trivy_arch="64bit" ;; \
      arm64) osv_arch="arm64"; trivy_arch="ARM64" ;; \
      *) echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    prebuilt_trivy="/opt/opensca/prebuilt/trivy_linux_${osv_arch}"; \
    prebuilt_osv="/opt/opensca/prebuilt/osv-scanner_linux_${osv_arch}"; \
    prebuilt_wheels="/opt/opensca/prebuilt/wheels"; \
    # BUILD_MODE=offline：缺任何预置件就在开头直接失败，而不是构建到一半才报错
    if [ "${BUILD_MODE}" = "offline" ]; then \
      for f in "${prebuilt_trivy}" /opt/jelly-src/lib/main.js "${prebuilt_osv}"; do \
        [ -e "$f" ] || { echo "BUILD_MODE=offline 但缺少预置件: $f" >&2; exit 1; }; \
      done; \
      ls "${prebuilt_wheels}"/*.whl >/dev/null 2>&1 || { echo "BUILD_MODE=offline 但缺少预置 wheels: ${prebuilt_wheels}" >&2; exit 1; }; \
    fi; \
    # trivy：auto/offline 优先预置件；online 强制联网
    if [ "${BUILD_MODE}" != "online" ] && [ -f "${prebuilt_trivy}" ]; then \
      echo "Using prebuilt trivy from build context"; \
      install -m 0755 "${prebuilt_trivy}" /usr/local/bin/trivy; \
    else \
      echo "Downloading trivy v${TRIVY_VERSION} (BUILD_MODE=${BUILD_MODE})"; \
      curl -fsSL --retry 3 --retry-delay 2 -o /tmp/trivy.tar.gz \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"; \
      tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
      chmod +x /usr/local/bin/trivy; \
      rm -f /tmp/trivy.tar.gz; \
    fi; \
    # pip 工具：版本全部固定；auto/offline 可用预置 wheel 离线装，online 强制走 PyPI
    if [ "${BUILD_MODE}" != "online" ] && ls "${prebuilt_wheels}"/*.whl >/dev/null 2>&1; then \
      echo "Installing scanner tools from prebuilt wheels (offline)"; \
      pip install --no-cache-dir --no-index \
        --find-links "${prebuilt_wheels}" \
        "semgrep==${SEMGREP_VERSION}" "zizmor==${ZIZMOR_VERSION}" \
        "depreach==${DEPREACH_VERSION}" "guarddog==${GUARDDOG_VERSION}" \
        "appthreat-vulnerability-db>=6.0,<7.0"; \
    else \
      echo "Installing scanner tools from PyPI (BUILD_MODE=${BUILD_MODE})"; \
      pip install --no-cache-dir ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} \
        ${PIP_CONSTRAINTS:+--constraint "${PIP_CONSTRAINTS}"} \
        "semgrep==${SEMGREP_VERSION}" "zizmor==${ZIZMOR_VERSION}" \
        "depreach==${DEPREACH_VERSION}" "guarddog==${GUARDDOG_VERSION}" \
        "appthreat-vulnerability-db>=6.0,<7.0"; \
    fi; \
    # R-19：ScanCode 许可证深度引擎（ARG 门控；独立 venv 隔离依赖锁）
    if [ "${INSTALL_SCANCODE}" = "true" ]; then \
      python -m venv /opt/scancode-venv; \
      /opt/scancode-venv/bin/pip install --no-cache-dir \
        -i "${PIP_INDEX_MIRROR}" "scancode-toolkit==${SCANCODE_VERSION}"; \
      /opt/scancode-venv/bin/scancode --version; \
      echo "R-19: 提醒 —— python:3.13-slim 缺 libgomp1 已在上方 apt 段补齐"; \
    fi; \
    # osv-scanner：prebuilt/ 按架构预置件 → 联网下载（不再依赖仓库根目录的 LFS 二进制）
    if [ "${BUILD_MODE}" != "online" ] && [ -f "${prebuilt_osv}" ]; then \
      echo "Using prebuilt osv-scanner for ${osv_arch}"; \
      install -m 0755 "${prebuilt_osv}" /usr/local/bin/osv-scanner; \
    else \
      echo "Downloading osv-scanner v${OSV_SCANNER_VERSION} (BUILD_MODE=${BUILD_MODE})"; \
      curl -fsSL --retry 3 --retry-delay 2 -o /usr/local/bin/osv-scanner \
        "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${osv_arch}"; \
      chmod +x /usr/local/bin/osv-scanner; \
    fi; \
    # jelly：真 CLI（jelly-builder 阶段已装好，含它自带的 node），整目录拷进来
    echo "Installing jelly from jelly-builder stage"; \
    cp -a /opt/jelly-src /opt/jelly; \
    chmod +x /opt/jelly/bin/jelly /opt/jelly/bin/node; \
    ln -sf /opt/jelly/bin/jelly /usr/local/bin/jelly; \
    jelly_version="$(/opt/jelly/bin/jelly --version)"; \
    [ "${jelly_version}" = "${JELLY_VERSION}" ] || { echo "jelly 版本不符: ${jelly_version} != ${JELLY_VERSION}" >&2; exit 1; }; \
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
# 注：jelly 不再用自建薄壳，改为 jelly-builder 阶段装好的真 CLI（见上方 runtime 里的 cp）

# ── 复制构建产物 ──
COPY --from=python-builder /app/deps /usr/local/lib/python3.13/site-packages/
# pip --target 会把控制台脚本（uvicorn/celery/opensca-scanner）放在 <target>/bin，
# 不在默认 PATH 上；显式加入 PATH，否则容器 CMD/worker 会 "exec uvicorn failed"
ENV PATH="/opt/jelly/bin:/usr/local/lib/python3.13/site-packages/bin:${PATH}"
COPY --from=web-builder  /app/dist          /app/web/dist

# ── 复制应用代码 ──
COPY opensca_scanner/opensca_scanner/  /app/opensca_scanner/
COPY config.json                       /app/
COPY VERSION                           /app/
# 交付镜像内自带真实 OpenSCA CLI（19MB）；docker/cli 的 launcher 仅作为旧部署兼容脚本保留。
COPY prebuilt/opensca-cli                /opt/opensca/bin/opensca-cli

# ── 防反编译加固（HARDEN_PYTHON，默认开启）──
# 机制已在本地验证（verify_bytecode_only）：-OO 编译到同位 + 删除 .py 源码 →
# ①交付物不含可读源码；②docstring/assert 被 -OO 剥离；③导入与语义不变。
# 开发环境 bind-mount 宿主源码，此块不生效（开发不受影响）；交付镜像默认无源码。
# 更强方案（Cython/Nuitka/PyArmor 编译为原生码）见 docs/hardening-anti-decompilation.md。
ARG HARDEN_PYTHON=true
RUN cd /app \
    && if [ "${HARDEN_PYTHON}" = "true" ]; then \
      python -OO -m compileall -b -q /app/opensca_scanner \
      && find /app/opensca_scanner -name '*.py' -delete \
      && python -c "import opensca_scanner.service.celery_app, opensca_scanner.service.registry_scan_bridge, opensca_scanner.service.binary_bridge" \
      && echo 'HARDEN_PYTHON: 字节码化交付完成（无 .py 源码残留）'; \
    else \
      echo 'HARDEN_PYTHON 关闭：交付物含源码（仅限内部开发镜像）'; \
    fi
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
CMD ["python", "-m", "celery", "-A", "opensca_scanner.service.celery_app", "worker", "--loglevel=info", "-Q", "training"]
