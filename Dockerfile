# OpenSCA Scanner — 多架构 Dockerfile
#
# 支持 amd64 (x86_64) + arm64 双架构
# 构建前需确保 Docker Buildx 已启用：
#   docker buildx create --name multiarch --driver docker-container --use
#   docker buildx build --platform linux/amd64,linux/arm64 -t opensca-scanner:latest .
#
# 单架构构建（默认）：
#   docker build -t opensca-scanner:latest .
#
# 运行：
#   docker run -p 8000:8000 opensca-scanner:latest
#
# 完整部署（推荐）：
#   docker compose up -d
#
# 环境变量：
#   DATABASE_URL          — PostgreSQL 连接字符串（可选，留空使用 JSON 文件存储）
#   OPESCA_JWT_SECRET     — JWT 签名密钥
#   LLM_API_KEY           — DeepSeek/OpenAI API Key（可选）

# ── 第一阶段：构建前端 ──
# Node.js 22 已原生支持 ARM64
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /app
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ── 第二阶段：构建 Python 后端 ──
# Python 3.13 已原生支持 ARM64
FROM --platform=$BUILDPLATFORM python:3.13-slim AS builder
WORKDIR /app
COPY opensca_scanner/pyproject.toml ./
RUN pip install --no-cache-dir build && python -m build --wheel
RUN pip install --no-cache-dir --target=/app/deps ./dist/*.whl

# ── 第三阶段：运行环境 ──
# TARGETPLATFORM 由 Buildx 自动注入（如 linux/amd64, linux/arm64）
ARG TARGETPLATFORM
FROM python:3.13-slim
WORKDIR /app

# 安装系统运行时依赖
# 不同架构下包名一致，Apt 会自动选择对应架构版本
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 安装 Python 运行时依赖
RUN pip install --no-cache-dir \
    fastapi uvicorn jinja2 pyyaml httpx requests \
    pydantic pydantic-settings typer rich \
    psycopg2-binary

# 复制构建产物
COPY --from=builder /app/deps /usr/local/lib/python3.13/site-packages/
COPY --from=web-builder /app/dist /app/web/dist

# 复制应用代码
COPY opensca_scanner/opensca_scanner/ /app/opensca_scanner/
COPY config.json /app/
COPY VERSION /app/

# 标记支持的架构（用于 docker manifest 信息展示）
LABEL org.opencontainers.image.title="OpenSCA Scanner"
LABEL org.opencontainers.image.description="供应链安全评估引擎"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.platforms="linux/amd64, linux/arm64"

# 默认启动 API 服务
EXPOSE 8000
CMD ["uvicorn", "opensca_scanner.service.fastapi_app:app", "--host", "0.0.0.0", "--port", "8000"]
