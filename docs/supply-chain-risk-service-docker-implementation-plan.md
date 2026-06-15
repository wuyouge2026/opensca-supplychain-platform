# 供应链安全风险评估服务 Docker 化落地实施方案

## 1. 目标

面向“尽快开展供应链安全风险评估服务”，采用可快速交付、可逐步企业化扩展的架构：

```text
React Web
  -> SpringBoot 业务中台
  -> MySQL / Redis / MinIO
  -> Python Scanner API / Worker
  -> OpenSCA / Trivy / Semgrep / OSV / SBOM / NLP / 报告生成
```

本方案优先满足：

- 本机 Docker Desktop 可一键启动和演示。
- 保留现有 Python 扫描引擎、规则、SBOM、报告、AI/NLP 能力。
- 用 SpringBoot 承担正式服务所需的业务中台能力。
- 用 MySQL 固化业务数据，用 Redis 承载短期状态和队列能力，用 MinIO 存放大文件。

## 2. 总体原则

1. 不重写 Python 扫描核心。
2. SpringBoot 不直接执行扫描工具，只负责任务、流程、权限和业务数据。
3. 扫描输入输出全部对象化：源码包、SBOM、报告、原始结果进入 MinIO。
4. MySQL 只存业务关系、状态、摘要、索引和审计。
5. Redis 只存缓存、临时状态、锁和任务过程信息。
6. 先用 Docker Compose 单机交付，后续再升级 Kubernetes。

## 3. 推荐容器组合

| 容器 | 职责 | 说明 |
| --- | --- | --- |
| `web` | 前端静态资源和反向代理 | React 构建产物 + Nginx |
| `spring-api` | 业务中台 | 用户、项目、供应商、任务、风险、报告、审计 |
| `mysql` | 主业务库 | 持久化业务数据 |
| `redis` | 缓存/状态/锁 | 任务状态、进度、短日志、限流、分布式锁 |
| `minio` | 对象存储 | 上传包、报告、SBOM、原始扫描结果、模型可选 |
| `scanner-api` | Python 扫描服务 API | 接收扫描任务、查询扫描能力、回传结果 |
| `scanner-worker` | Python 扫描 Worker | 执行 OpenSCA/Trivy/Semgrep/OSV/NLP/SBOM/报告 |
| `scanner-beat` | 定时任务，可选 | 情报更新、规则更新、定时仓库扫描 |

## 4. 逻辑架构

```text
评估人员
  |
  v
React Web
  |
  v
SpringBoot API
  |-- MySQL: 用户、客户、项目、任务、风险、报告、审计
  |-- Redis: 任务进度、缓存、锁
  |-- MinIO: 上传包、报告、SBOM、原始结果
  |
  v
Python Scanner API
  |
  v
Redis/Celery Queue
  |
  v
Python Scanner Worker
  |-- OpenSCA CLI
  |-- Trivy
  |-- Semgrep
  |-- OSV-Scanner
  |-- chinese-roberta-wwm-ext / fine-tuned model
  |-- SBOM / Report Renderer
  |
  v
MinIO + Callback to SpringBoot
```

## 5. 本机 Docker Desktop 部署边界

推荐本机配置：

| 项 | 建议 |
| --- | --- |
| CPU | 4 核起步，8 核更好 |
| 内存 | 8GB 起步，12GB+ 更稳 |
| 磁盘 | 至少预留 30GB |
| Docker Desktop | 启用 WSL2 后端 |
| 模型 | 通过 volume 挂载，不打进镜像 |
| 扫描工具 | 优先打入 scanner 镜像，或挂载工具目录 |

建议目录：

```text
D:\opensca-service\
  .env
  docker-compose.yml
  volumes\
    mysql\
    redis\
    minio\
    reports\
    models\
    tools\
  spring-api\
  scanner\
  web\
```

本机已有模型目录：

```text
D:\Thinkpad\Desktop\新的\供应链\chinese-roberta-wwm-ext
```

建议容器挂载为：

```text
/models/chinese-roberta-wwm-ext
```

微调模型建议输出并挂载为：

```text
D:\Thinkpad\Desktop\新的\供应链\models\fine-tuned
  -> /models/fine-tuned
```

## 6. 业务分工

### 6.1 SpringBoot 业务中台

负责：

- 登录认证、权限、角色、审计。
- 客户/租户、工作空间、项目管理。
- 供应商、资产、组件台账。
- 扫描任务创建、取消、查询、归档。
- 风险发现、人工复核、复测闭环。
- 报告记录、下载授权、归档管理。
- 调用 Python Scanner，接收扫描完成回调。

不负责：

- 直接调用 OpenSCA/Trivy/Semgrep 等扫描工具。
- 直接执行 AI/NLP 推理。
- 直接生成 SBOM 和正式报告。

### 6.2 Python Scanner 服务

负责：

- 拉取 MinIO 中的源码包/制品包。
- 解压到隔离工作目录。
- 编排 OpenSCA、Trivy、Semgrep、OSV-Scanner 等工具。
- 执行规则检测、评分、SBOM 生成、报告生成。
- 调用 NLP/AI 模型做恶意包辅助分析。
- 将报告、SBOM、原始结果写回 MinIO。
- 通过 callback 或轮询接口通知 SpringBoot。

不负责：

- 业务权限。
- 客户/项目主数据管理。
- 风险人工复核流程。
- 长期业务台账。

## 7. 关键流程

### 7.1 创建扫描任务

```text
1. 前端选择客户、项目、扫描类型。
2. 前端上传源码包/制品包到 SpringBoot。
3. SpringBoot 将文件写入 MinIO。
4. SpringBoot 创建 scan_task 记录，状态 CREATED/UPLOADED。
5. SpringBoot 调用 scanner-api 创建扫描任务。
6. scanner-api 接收任务后入队，返回 scanner_task_id。
7. SpringBoot 更新状态为 QUEUED。
```

### 7.2 执行扫描

```text
1. scanner-worker 从队列领取任务。
2. 状态变为 RUNNING。
3. 下载 MinIO 输入对象。
4. 调用扫描工具和规则引擎。
5. 生成 result.json、sbom.json、report.html、report.pdf。
6. 上传输出对象到 MinIO。
7. 调用 SpringBoot callback。
8. SpringBoot 入库 scan_result、finding、asset、report、sbom_record。
9. 状态变为 COMPLETED 或 FAILED。
```

### 7.3 风险闭环

```text
1. 评估人员查看 finding 列表。
2. 标记误报、确认、待修复、已修复。
3. 录入复核意见和修复建议。
4. 发起复测任务。
5. 复测结果关联原 finding。
6. 报告归档。
```

## 8. MySQL 核心表

第一阶段至少需要：

| 表 | 用途 |
| --- | --- |
| `sys_user` | 用户 |
| `sys_role` | 角色 |
| `sys_user_role` | 用户角色关系 |
| `tenant` | 客户/租户 |
| `workspace` | 工作空间 |
| `project` | 项目 |
| `supplier` | 供应商 |
| `asset` | 组件/制品资产 |
| `scan_task` | 扫描任务 |
| `scan_result` | 扫描结果摘要 |
| `finding` | 风险发现 |
| `finding_review` | 人工复核 |
| `finding_retest` | 复测记录 |
| `report` | 报告记录 |
| `sbom_record` | SBOM 记录 |
| `audit_log` | 审计日志 |
| `system_config` | 系统配置 |

大字段处理原则：

| 数据 | 存储位置 |
| --- | --- |
| 上传源码包 | MinIO |
| 制品包 | MinIO |
| PDF/HTML 报告 | MinIO |
| SBOM JSON/XML | MinIO |
| 原始扫描结果 | MinIO |
| 报告摘要、对象 key、状态 | MySQL |
| 任务进度、短日志 | Redis |

## 9. Redis Key 规划

```text
scan:task:{task_id}:status       当前状态
scan:task:{task_id}:progress     当前进度
scan:task:{task_id}:log_tail     最近日志
scan:task:{task_id}:heartbeat    worker 心跳
scan:lock:{project_id}           项目扫描锁
rate:scan:{tenant_id}            租户限流
cache:user:{user_id}:permissions 权限缓存
```

Redis 数据应设置 TTL，最终结果以 MySQL/MinIO 为准。

## 10. 任务状态

| 状态 | 说明 |
| --- | --- |
| `CREATED` | 已创建 |
| `UPLOADED` | 输入文件已上传 |
| `QUEUED` | 已入队 |
| `RUNNING` | 扫描中 |
| `COMPLETED` | 扫描完成 |
| `FAILED` | 扫描失败 |
| `CANCELLED` | 已取消 |
| `REVIEWING` | 复核中 |
| `ARCHIVED` | 已归档 |

## 11. API 边界

### 11.1 SpringBoot 对前端

建议接口：

```text
POST   /api/auth/login
GET    /api/me

GET    /api/projects
POST   /api/projects
GET    /api/projects/{id}

POST   /api/scans
GET    /api/scans
GET    /api/scans/{id}
POST   /api/scans/{id}/cancel

GET    /api/findings
GET    /api/findings/{id}
POST   /api/findings/{id}/review
POST   /api/findings/{id}/retest

GET    /api/reports
GET    /api/reports/{id}/download

GET    /api/sbom
GET    /api/audit
```

### 11.2 SpringBoot 对 Python Scanner

建议接口：

```text
GET    /scanner/health
GET    /scanner/capabilities
POST   /scanner/tasks
GET    /scanner/tasks/{id}
POST   /scanner/tasks/{id}/cancel
```

创建任务请求示例：

```json
{
  "businessTaskId": "scan_20260615_0001",
  "projectId": "project_001",
  "inputObjectKey": "uploads/project_001/source.zip",
  "outputPrefix": "results/scan_20260615_0001/",
  "scanOptions": {
    "enableOpenSCA": true,
    "enableTrivy": true,
    "enableSemgrep": true,
    "enableOSV": true,
    "enableAI": true,
    "aiModelPath": "/models/fine-tuned",
    "formats": ["json", "html", "pdf", "cyclonedx"]
  },
  "callbackUrl": "http://spring-api:8080/api/internal/scanner/callback"
}
```

回调示例：

```json
{
  "businessTaskId": "scan_20260615_0001",
  "scannerTaskId": "scanner_a1b2c3",
  "status": "COMPLETED",
  "summary": {
    "overallScore": 78.5,
    "critical": 2,
    "high": 8,
    "medium": 12,
    "low": 20
  },
  "objects": {
    "resultJson": "results/scan_20260615_0001/result.json",
    "reportHtml": "results/scan_20260615_0001/report.html",
    "reportPdf": "results/scan_20260615_0001/report.pdf",
    "sbomJson": "results/scan_20260615_0001/sbom.json"
  }
}
```

## 12. Docker Compose 落地步骤

### 12.1 第一阶段 Compose

优先跑通：

```text
redis
minio
scanner-api
scanner-worker
web
```

目标：

- 现有 Python 扫描服务容器化。
- MinIO 存输入包和报告。
- Redis/Celery 执行异步扫描。
- Web 可创建任务、查看结果、下载报告。

### 12.2 第二阶段 Compose

新增：

```text
mysql
spring-api
```

目标：

- 前端接口切换到 SpringBoot。
- SpringBoot 调用 scanner-api。
- 扫描结果落 MySQL。
- 旧 FastAPI 中的业务管理接口逐步下线或转为内部扫描接口。

### 12.3 第三阶段 Compose

增强：

```text
scanner-beat
nginx gateway
backup job
monitoring optional
```

目标：

- 定时情报更新。
- 统一反向代理。
- 备份 MySQL 和 MinIO。
- 健康检查和日志归档。

## 13. 分阶段实施计划

### 第 1 周：扫描服务 Docker 化

任务：

- 梳理现有 `docker-compose.yml`。
- 保留 Redis、MinIO、Python API、Worker。
- 将模型目录挂载进 scanner 容器。
- 将 OpenSCA/Trivy/Semgrep/OSV 等工具打入镜像或挂载。
- 将扫描输入从本机路径改造为 MinIO object key。
- 将扫描输出写入 MinIO。

当前落地约定：

```text
API 文档:
  http://localhost:8000/docs

Scanner 内部接口:
  GET  /api/internal/scanner/health
  GET  /api/internal/scanner/capabilities
  POST /api/internal/scanner/tasks
  GET  /api/internal/scanner/tasks/{scanner_task_id}

MinIO 控制台:
  http://localhost:9001
```

本机启动：

```powershell
copy .env.example .env
docker compose up -d --build
docker compose ps
docker compose logs -f api worker
```

模型挂载：

```text
OPENSCA_MODEL_DIR=D:/Thinkpad/Desktop/新的/供应链/chinese-roberta-wwm-ext

# 首次启动时，如果微调模型目录还不存在，可以先指向 base model。
OPENSCA_FINE_TUNED_DIR=D:/Thinkpad/Desktop/新的/供应链/chinese-roberta-wwm-ext

# 微调完成后再切换为：
OPENSCA_FINE_TUNED_DIR=D:/Thinkpad/Desktop/新的/供应链/models/fine-tuned
```

验收：

- `docker compose up -d` 后服务启动。
- 能上传一个测试项目包。
- 能执行一次扫描。
- 能生成 JSON/HTML/SBOM 报告。
- 能查看 worker 日志和任务状态。

本机实际启动记录（2026-06-16）：

```powershell
docker info
docker compose config
docker compose up -d --build
docker compose ps
Invoke-RestMethod -Uri http://localhost:8000/health
Invoke-RestMethod -Uri http://localhost:8000/api/internal/scanner/health
Invoke-RestMethod -Uri http://localhost:8000/api/internal/scanner/capabilities
(Invoke-WebRequest -Uri http://localhost -UseBasicParsing).StatusCode
```

最终状态：

```text
opensca-api      Up (healthy)  http://localhost:8000
opensca-worker   Up (healthy)
opensca-beat     Up (healthy)
opensca-redis    Up (healthy)  localhost:6379
opensca-minio    Up (healthy)  http://localhost:9001
opensca-web      Up            http://localhost
```

接口验收结果：

- `GET http://localhost:8000/health` 返回 `status=ok, version=0.1.0`。
- `GET http://localhost:8000/api/internal/scanner/health` 返回 scanner 能力信息。
- `GET http://localhost:8000/api/internal/scanner/capabilities` 返回支持 MinIO、本地 artifact、`json/html/pdf/cyclonedx` 等能力。
- `GET http://localhost` 返回 HTTP 200。

启动排障记录：

| 问题 | 现象 | 处理 |
| --- | --- | --- |
| Docker Desktop 权限/引擎访问 | `permission denied while trying to connect to the docker API at npipe:////./pipe/docker_engine` | 确认 Docker Desktop 已启动，当前用户可访问 Docker 引擎；重新执行 `docker info`。 |
| Docker Hub 镜像源不稳定 | 拉取 `minio/minio`、`redis`、`nginx` 时 Docker Hub 代理返回 `500 Internal Server Error` | MinIO 改用 `quay.io/minio/minio`；Redis、Nginx、Node、Python 改用 `public.ecr.aws/docker/library/*`。 |
| 前端依赖 peer 冲突 | Dockerfile 中 `npm ci` 因 `@types/react@19` 和 `@mui/icons-material@5.15.0` 冲突失败 | Dockerfile 使用 `npm ci --legacy-peer-deps`，保持与当前 lockfile 兼容。 |
| 前端构建导出缺失 | `BinaryCenter.jsx` 引用 `{ api }`、`formatBytes`，但模块未导出 | 补 `api` 命名导出、`formatBytes` 工具函数，并修正 `severityColor` 映射调用。 |
| API 缺文件上传依赖 | FastAPI 启动时报 `Form data requires "python-multipart" to be installed` | 将 `python-multipart` 加入 Python 基础依赖和 Docker 运行时安装。 |
| API 缺 NLP 基础依赖 | 启动时报 `ModuleNotFoundError: No module named 'numpy'` | 将 `numpy` 加入 Python 基础依赖和 Docker 运行时安装。 |
| Celery 缺 Redis 客户端 | beat/worker 报 `AttributeError: 'NoneType' object has no attribute 'Redis'` | 将 Python 包 `redis` 加入基础依赖和 Docker 运行时安装。 |
| worker/beat 被误判 unhealthy | 进程已启动，但继承镜像默认 HTTP `/health` 检查，非 API 容器没有监听 8000 | 为 worker 增加 Celery ping 健康检查；为 beat 增加进程级健康检查。 |

### 第 2 周：SpringBoot + MySQL 骨架

任务：

- 创建 SpringBoot 项目。
- 接入 MySQL、Redis、MinIO SDK。
- 建立核心表结构。
- 实现用户、项目、扫描任务、报告基础 API。
- 实现调用 `scanner-api` 创建任务。
- 实现扫描完成 callback。

验收：

- SpringBoot 可以登录。
- 可以创建项目和扫描任务。
- 可以将任务投递给 Python Scanner。
- 可以接收回调并落库。

### 第 3 周：前端和业务流程闭环

任务：

- 前端接口切到 SpringBoot。
- 完成项目列表、任务列表、任务详情。
- 完成风险列表、报告下载、SBOM 下载。
- 完成风险复核和复测记录。
- 完成审计日志查询。

验收：

- 评估人员可以通过 Web 完成一次完整评估。
- 扫描任务状态可追踪。
- 报告可下载。
- 风险可复核、可复测、可归档。

### 第 4 周：服务化加固

任务：

- 任务限流和并发控制。
- 失败重试和超时控制。
- 权限分级。
- 审计日志完善。
- 数据备份脚本。
- 运行手册和故障处理手册。

验收：

- 单机版可交付。
- 能支撑多个项目连续扫描。
- 常见失败场景有日志、有状态、有重试。
- 有部署和运维文档。

## 14. 优先级

### 必须先做

1. Python Scanner 容器稳定运行。
2. MinIO 输入输出对象化。
3. Redis/Celery 异步扫描稳定。
4. SpringBoot 任务中心。
5. MySQL 风险台账。
6. 前端任务和报告页面打通。

### 可以后做

1. Kubernetes。
2. 多 worker 自动伸缩。
3. 高级监控平台。
4. 规则运营后台。
5. 多租户精细配额。
6. 模型训练平台化。

## 15. 主要风险和应对

| 风险 | 影响 | 应对 |
| --- | --- | --- |
| 扫描工具依赖复杂 | 镜像构建失败或体积过大 | 先挂载本机工具目录，稳定后再固化镜像 |
| Windows 路径和容器路径差异 | 扫描找不到文件 | 输入输出全部改为 MinIO object key |
| 模型体积大 | 镜像构建慢 | 模型用 volume 挂载 |
| 扫描任务耗时长 | API 阻塞 | 必须异步化，API 只创建任务 |
| 报告文件过大 | 数据库膨胀 | 大文件进入 MinIO，MySQL 只存 key |
| 重写后端范围失控 | 延误交付 | SpringBoot 只做业务中台，Python 继续做扫描 |

## 16. 近期开发任务清单

### Scanner 侧

- [ ] 定义 `scanner-api` 内部任务接口。
- [ ] 支持从 MinIO 下载输入包。
- [ ] 支持将扫描结果上传 MinIO。
- [ ] 支持 callback 通知 SpringBoot。
- [ ] 支持模型路径通过环境变量配置。
- [ ] 支持工具路径通过环境变量配置。
- [ ] 输出标准化 `result.json`。

### SpringBoot 侧

- [ ] 创建工程骨架。
- [ ] 建立 MySQL schema。
- [ ] 接入 Redis。
- [ ] 接入 MinIO。
- [ ] 实现认证和基础权限。
- [ ] 实现项目管理。
- [ ] 实现扫描任务管理。
- [ ] 实现扫描回调接口。
- [ ] 实现风险台账。
- [ ] 实现报告记录。

### Web 侧

- [ ] 登录接 SpringBoot。
- [ ] 项目中心接 SpringBoot。
- [ ] 扫描任务中心接 SpringBoot。
- [ ] 风险中心接 SpringBoot。
- [ ] 报告中心接 SpringBoot。
- [ ] SBOM 页面接 SpringBoot。

### 部署侧

- [ ] 编写 `.env.example`。
- [ ] 编写最终 `docker-compose.service.yml`。
- [ ] 编写初始化 SQL。
- [ ] 编写本机启动脚本。
- [ ] 编写备份脚本。
- [ ] 编写运维手册。

## 17. 最小可用版本定义

最小可用版本必须满足：

- Docker Desktop 本机一键启动。
- 可登录。
- 可创建项目。
- 可上传源码包。
- 可发起扫描。
- 可查看扫描状态。
- 可查看风险列表。
- 可下载 HTML/PDF/SBOM 报告。
- 可记录人工复核意见。
- 可查看审计日志。

## 18. 结论

最佳落地路径是：

```text
先 Docker 化现有 Python 扫描服务
再新增 SpringBoot + MySQL 业务中台
Redis 和 MinIO 作为基础设施
最终形成 Docker Compose 单机可交付评估服务
```

这条路线能最快形成可演示、可交付、可继续扩展的供应链安全风险评估服务。
