# OpenSCA Scanner — 运行手册与故障处理

> 版本: 1.0 | 最后更新: 2026-06-16
>
> 运维加固专题（2026-12-15）：[备份与恢复](ops/backup-restore.md) · [TLS/HTTPS 启用](ops/tls.md) · [交付就绪与数据合规检查单](ops/delivery-readiness.md)

---

## 1. 系统概述

### 1.1 架构

```
用户 → Nginx (80) → React SPA
                  → SpringBoot API (8080) → MySQL (3306)
                                          → Redis (6379)
                                          → MinIO (9000)
                                          → Python Scanner API (8000)
                                            → Celery Worker
```

### 1.2 容器清单

| 容器 | 镜像 | 端口 | 健康检查 |
|------|------|------|----------|
| opensca-web | nginx:1.27-alpine | 80 | N/A |
| opensca-api | opensca-scanner-api | 8000 | `/health` |
| opensca-worker | opensca-scanner-api | — | Celery ping |
| opensca-beat | opensca-scanner-api | — | 进程检查 |
| opensca-spring-api | opensca-spring-api | 8080 | `/api/health` |
| opensca-mysql | mysql:8.4 | 3307 | mysqladmin ping |
| opensca-redis | redis:7-alpine | 6379 | redis-cli ping |
| opensca-minio | minio | 9000/9001 | `/minio/health/live` |

---

## 2. 启动与停止

### 2.1 首次启动

```powershell
# 1. 准备配置文件
copy .env.example .env

# 2. 创建网络和数据卷（docker compose 自动处理）

# 3. 构建并启动所有服务
docker compose up -d --build

# 4. 检查服务状态
docker compose ps

# 5. 查看日志
docker compose logs -f api worker spring-api
```

### 2.2 日常启停

```powershell
# 启动
docker compose up -d

# 停止
docker compose down

# 停止并删除数据卷（谨慎！会丢失数据）
docker compose down -v
```

### 2.3 灰度更新某个服务

```powershell
# 仅重新构建和启动 API 服务
docker compose up -d --build api

# 仅重启 Worker
docker compose restart worker
```

---

## 3. 接口验证

### 3.1 健康检查

```powershell
# Python Scanner
Invoke-RestMethod -Uri http://localhost:8000/health

# SpringBoot
Invoke-RestMethod -Uri http://localhost:8080/api/health

# Web 前端
(Invoke-WebRequest -Uri http://localhost -UseBasicParsing).StatusCode
```

### 3.2 基本功能验证

```powershell
# 获取 Scanner 能力
Invoke-RestMethod -Uri http://localhost:8000/api/internal/scanner/capabilities

# 登录 (SpringBoot)
$body = @{ username = "admin"; password = "admin123" } | ConvertTo-Json
$token = (Invoke-RestMethod -Uri http://localhost:8080/api/auth/login -Method Post -Body $body -ContentType "application/json").token

# 创建项目
$headers = @{ Authorization = "Bearer $token" }
$body = @{ name = "测试项目" } | ConvertTo-Json
Invoke-RestMethod -Uri http://localhost:8080/api/projects -Method Post -Body $body -ContentType "application/json" -Headers $headers
```

---

## 4. 服务化加固特性

### 4.1 限流

- 默认策略: 每个 IP 每分钟最多 **100 次请求**
- 扫描 API（`/api/scans/*`）: 每分钟最多 **10 次请求**
- 超过限制返回 HTTP 429 + JSON 错误消息
- 可通过修改 `RateLimitFilter.java` 调整阈值

### 4.2 重试

- Scanner API 调用失败时自动重试 **最多 3 次**
- 指数退避: 2s → 4s → 8s（上限 10s）
- 超时: **180 秒** 无响应视为失败
- 可通过环境变量 `SCANNER_MAX_RETRIES` 和 `SCANNER_TASK_TIMEOUT_MS` 配置

### 4.3 权限分级

| 角色 | 访问范围 |
|------|----------|
| ADMIN | 全部端点，包括审计日志/系统配置/租户管理 |
| USER | 项目/扫描/风险/报告/SBOM 等业务操作 |

默认初始用户 `admin` 具有 ADMIN 角色。

### 4.4 审计日志

关键操作自动写入 `audit_log` 表：

| 操作 | 触发点 |
|------|--------|
| `CREATE_PROJECT` | 创建项目 |
| `CANCEL_SCAN` | 取消扫描任务 |
| `SCAN_CALLBACK` | 扫描完成回调 |
| `REVIEW_FINDING` | 风险复核 |
| `RETEST_FINDING` | 发起复测 |

---

## 5. 数据备份与恢复

> 完整步骤、状态文件语义、恢复演练与 RTO/RPO 见 [备份与恢复手册](ops/backup-restore.md)。以下命令为快速参考。

### 5.1 自动备份

```powershell
# 备份所有数据（MySQL + MinIO）
bash scripts/backup.sh

# 仅备份 MySQL
bash scripts/backup.sh mysql

# 备份至指定目录
./scripts/backup.sh
```

备份文件输出至 `./backups/YYYY-MM-DD_HHMMSS/`。

### 5.2 手动备份 MySQL

```powershell
docker exec opensca-mysql-1 mysqldump -u opensca -p opensca > backup.sql
```

### 5.3 恢复 MySQL

```powershell
# 方式一：通过容器恢复
docker exec -i opensca-mysql-1 mysql -u opensca -p opensca < backup.sql

# 方式二：停机后挂载恢复
docker compose down
# 替换 mysql 数据卷目录
docker compose up -d mysql
```

### 5.4 恢复 MinIO

```powershell
docker run --rm \
  --volumes-from opensca-minio-1 \
  -v ./backups:/backup \
  alpine:3.19 \
  tar xzf /backup/minio_data.tar.gz -C /data
```

---

## 6. 常见故障处理

### 6.1 容器启动失败

| 症状 | 可能原因 | 处理 |
|------|----------|------|
| `docker compose up` 报权限错误 | Docker Desktop 未启动 | 启动 Docker Desktop，确认 `docker info` 正常 |
| MySQL 反复重启 | 数据目录权限或磁盘空间 | `docker compose logs mysql` 查看错误 |
| API 容器报 `Cannot connect to Redis` | Redis 未就绪 | 检查 Redis 健康状态；增加 depends_on 的 `condition: service_healthy` |
| Worker 报 `No module named 'numpy'` | Python 依赖未安装 | Dockerfile 中加入 `pip install numpy redis python-multipart` |

### 6.2 镜像拉取失败

确认 Docker Hub 镜像源可用，如遇超时可使用镜像加速器或 ECR 替代：

```
# 已替换为 AWS ECR 的镜像
redis → public.ecr.aws/docker/library/redis:7-alpine
mysql → public.ecr.aws/docker/library/mysql:8.4
nginx → public.ecr.aws/docker/library/nginx:1.27-alpine
minio → quay.io/minio/minio
```

### 6.3 前端构建失败

```powershell
# 依赖冲突时使用 legacy-peer-deps
cd web && npm ci --legacy-peer-deps
```

### 6.4 扫描任务一直处于 QUEUED

```powershell
# 检查 Worker 日志
docker compose logs worker

# 检查 Redis 队列
docker exec opensca-redis-1 redis-cli LLEN celery

# 手动触发一次 Worker 消费
docker compose restart worker
```

### 6.5 报告下载失败

- 确认 MinIO 服务运行正常: `http://localhost:9001`
- 确认 MinIO bucket `opensca-artifacts` 存在
- 确认报告文件 object key 存在于 MinIO 中
- 检查 SpringBoot 日志中 MinIO 相关错误

### 6.6 磁盘空间告警

```powershell
# 查看 Docker 磁盘使用
docker system df

# 清理未使用的镜像、容器和数据卷
docker system prune -a

# 清理特定数据卷（谨慎！会丢失数据）
docker volume rm opensca_opensca-mysql
```

---

## 7. 性能调优

### 7.1 Docker 资源限制

在 `docker-compose.yml` 中为容器添加资源限制：

```yaml
services:
  api:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 2G
        reservations:
          memory: 1G
```

### 7.2 JVM 调优

```yaml
services:
  spring-api:
    environment:
      JAVA_OPTS: "-Xms512m -Xmx2g -XX:+UseG1GC"
```

### 7.3 MySQL 调优

```yaml
services:
  mysql:
    command:
      - --character-set-server=utf8mb4
      - --collation-server=utf8mb4_unicode_ci
      - --innodb_buffer_pool_size=2G
      - --max_connections=200
```

---

## 8. 监控

当前支持的监控端点：

| 端点 | 说明 |
|------|------|
| `http://localhost:8000/health` | Python Scanner 健康检查 |
| `http://localhost:8080/actuator/health` | SpringBoot 健康检查（含 liveness/readiness probe） |
| `http://localhost:9001` | MinIO 控制台 |

建议后续集成：

- Prometheus + Grafana（API QPS / 队列长度 / Worker 状态）
- ELK / Loki（日志聚合）
- Docker 资源监控（cAdvisor / Prometheus Node Exporter）
