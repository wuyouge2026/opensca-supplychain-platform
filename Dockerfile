# OpenSCA Scanner — 多阶段构建 Dockerfile
#
# 构建：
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
FROM node:22-alpine AS web-builder
WORKDIR /app
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ── 第二阶段：构建 Python 后端 ──
FROM python:3.13-slim AS builder
WORKDIR /app
COPY opensca_scanner/pyproject.toml ./
RUN pip install --no-cache-dir build && python -m build --wheel
RUN pip install --no-cache-dir --target=/app/deps ./dist/*.whl

# ── 第三阶段：运行环境 ──
FROM python:3.13-slim
WORKDIR /app

# 安装运行时依赖（含 PostgreSQL 支持）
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

# 默认启动 API 服务
EXPOSE 8000
CMD ["uvicorn", "opensca_scanner.service.fastapi_app:app", "--host", "0.0.0.0", "--port", "8000"]
