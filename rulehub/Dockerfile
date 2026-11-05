# RuleHub — 规则库/特征库中心服务
# 构建: docker build -t opensca/rulehub:1.0.0 .
# 运行: 见 docker-compose.rulehub.yml
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY rulehub ./rulehub
COPY rulehub_client ./rulehub_client
COPY pytest.ini ./pytest.ini
COPY tests ./tests

ENV RULEHUB_DATA_DIR=/data \
    RULEHUB_HOST=0.0.0.0 \
    RULEHUB_PORT=8300 \
    PYTHONUNBUFFERED=1

VOLUME ["/data"]
EXPOSE 8300

# 客户端 CLI 也随镜像提供，可在组件节点复用同一镜像做更新代理
CMD ["python", "-m", "rulehub", "serve"]
