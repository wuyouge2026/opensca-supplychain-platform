# RuleHub — 供应链安全评估平台规则库 / 特征库中心

集中托管平台各检测组件（OpenSCA、Trivy、Semgrep、OSV-Scanner、Jelly 等）的
规则库 / 特征库：**在线同步上游 → 版本化发布 → 生成全量 / 增量更新包 → 各组件在线拉取应用**。
部署在服务端后，平台内所有"规则库 / 特征库"更新统一连接本服务。

- 技术栈：Python 3.10+ / FastAPI / SQLite / 标准库打包（零重型依赖，单容器部署）
- 部署形态：独立服务（与 `spring-api`、`opensca_scanner` 平级），Docker Compose 一键启动
- 管理方式：REST API + 内置管理页 `/admin`

---

## 1. 架构与数据流

```
                ┌────────────────────────────────────────────────┐
  上游权威源     │                RuleHub 服务端                   │
 (OSV/CISA/     │  channels: platform / trivy-db / osv /          │
  SPDX/EOL/     │            semgrep-rules / license-snapshot /   │
  semgrep-rules)│            models / 自定义通道                   │
      │         │                                                │
      │ sync    │  syncer ──▶ staging ──▶ Publisher              │
      └────────▶│   (内置平台情报源 / GitHub tarball / OSV zip /   │
                │    URL 清单 / 管理员上传包)                       │
                │              │ 内容哈希幂等发布                  │
                │              ▼                                 │
                │   v-{version}/ 目录 + full-{version}.tar.gz     │
                │   + 按需生成 incr-{since}-to-{version}.tar.gz   │
                └───────────────┬────────────────────────────────┘
                                │ GET /api/v1/channels/{ch}/download
                                ▼
                ┌────────────────────────────────────────────────┐
                │  rulehub_client（各检测组件节点上的更新代理）      │
                │  查 latest → 下载(增量优先/全量兜底) → sha256 校验│
                │  → 原子替换 libpack 子目录 → 记录 state         │
                └────────────────────────────────────────────────┘
```

### 通道（Channel）与 libpack 子目录映射

客户端应用位置与 `opensca_scanner.core.runtime_mode` 的 libpack 约定完全对齐
（即组件侧只需把 `OPENSCA_LIBPACK_ROOT` 指向客户端 `--root` 同一路径）：

| 通道 | 内容 | libpack 落位 | 默认来源 |
|------|------|--------------|----------|
| `platform` | cn_vuln_db / malicious_packages / license_db / eol-db / kev / epss 等 | `platform/` | 在线同步（内置 5 个情报源）+ 管理员上传合并 |
| `trivy-db` | Trivy 漏洞库 `db/trivy.db` | `trivy/` | 离线制作后上传 |
| `osv` | OSV-Scanner 离线库（按生态 zip） | `osv/` | 在线同步 |
| `semgrep-rules` | Semgrep SAST 规则 | `semgrep/rules/` | 在线同步（semgrep-rules develop 分支） |
| `license-snapshot` | 许可证快照 | libpack 根目录 | 上传 |
| `models` | NLP / AI 特征模型 | `models/` | 上传 |
| 自定义通道 | 任意规则/特征文件集合 | `channels/{通道名}/` | 上传时自动建通道 |

---

## 2. 快速开始

### 2.1 服务端

```bash
cd rulehub
# .env 中设置强随机 Token（生产必须更换）
echo "RULEHUB_ADMIN_TOKEN=$(python -c 'import secrets;print(secrets.token_urlsafe(24))')" >> .env
echo "RULEHUB_READER_TOKEN=$(python -c 'import secrets;print(secrets.token_urlsafe(24))')" >> .env

docker compose -f docker-compose.rulehub.yml up -d --build
# 管理页: http://<host>:8300/admin   API 文档: http://<host>:8300/api/v1/docs
```

裸机运行（无 Docker）：

```bash
pip install -r requirements.txt
RULEHUB_TOKENS="admin:<token>,scanner:<token>" python -m rulehub serve --port 8300
```

### 2.2 组件节点接入（rulehub_client）

```bash
# 常驻代理：每小时检查一次，应用到 libpack（与组件 OPENSCA_LIBPACK_ROOT 同一路径）
python -m rulehub_client daemon \
  --hub http://<rulehub-host>:8300 \
  --token <reader-token> \
  --root /opt/opensca/libpack --interval 3600

# 单次更新 / 查看本地版本
python -m rulehub_client update  --hub ... --token ... --root ...
python -m rulehub_client status  --hub ... --token ... --root ...
```

---

## 3. REST API（前缀 `/api/v1`）

认证：`Authorization: Bearer <token>`。`admin` 角色可发布；其余 Token 只读。
（无认证：`GET /health`；管理页：`GET /admin`）

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/channels` | 通道列表（含最新版本） |
| POST | `/channels` | 创建通道 `{name, kind: upload\|sync, upstream, description}` |
| PATCH | `/channels/{name}` | 更新通道配置（upstream 同步源 / 描述；如调整 osv  ecosystems） |
| DELETE | `/channels/{name}` | 删除通道及全部版本 |
| GET | `/channels/{name}/versions` | 版本列表 |
| GET | `/channels/{name}/latest` | 最新版本及 manifest |
| GET | `/channels/{name}/manifest?version=` | 指定版本文件清单（path/size/sha256） |
| GET | `/channels/{name}/packages?version=&kind=full` | 该版本可用更新包 |
| GET | `/channels/{name}/packages?version=&kind=incremental&since=` | 生成/获取相对 since 的增量包 |
| GET | `/channels/{name}/download?version=&kind=full` | 下载全量包（响应头 `X-Package-Sha256` 供校验） |
| GET | `/channels/{name}/download?version=&kind=incremental&since=` | 下载增量包 |
| POST | `/channels/{name}/upload` | 上传 tar.gz/zip 发布新版本（admin；通道不存在则自动创建） |
| POST | `/channels/{name}/sync` | 触发上游同步（admin；返回 job_id 与 executor）。同通道已有运行中任务时返回 **409 防重入**；配置 `RULEHUB_BROKER_URL` 时投递 Celery worker |
| GET | `/jobs` | 任务历史列表（`?channel=&limit=`），查询时对超时僵死任务懒清理 |
| GET | `/jobs/{id}` | 查询任务状态（running 超过 `RULEHUB_JOB_STALE_SECONDS` 判定僵死并标记失败） |
| GET | `/auth/whoami` | 验证当前 Token 有效性与角色（组件接入自检 / 轮换验证） |

示例：

```bash
# 上传离线制作的 trivy-db（由 aquasecurity/trivy 离线导出或 trivy-db 官方制品解包）
curl -H "Authorization: Bearer $ADMIN" \
  -F "file=@trivy-db-20261105.tar.gz" \
  "http://127.0.0.1:8300/api/v1/channels/trivy-db/upload"

# 触发 semgrep-rules 同步并轮询结果
JOB=$(curl -s -X POST -H "Authorization: Bearer $ADMIN" \
  "http://127.0.0.1:8300/api/v1/channels/semgrep-rules/sync" | jq -r .job_id)
curl -s -H "Authorization: Bearer $ADMIN" "http://127.0.0.1:8300/api/v1/jobs/$JOB"
```

### 更新包格式

tar.gz，根内含 `manifest.json`（channel/version/files[path,size,sha256]/deletes）与规则文件。
增量包 `files` 仅含新增/修改文件，`deletes` 为被删除路径列表；客户端按
"先删后放 → sha256 校验 → 原子替换" 应用，任一步失败不会破坏现有规则目录。

---

## 3.5 供应链安全评估平台接入（opensca_scanner / spring-api）

平台已完成与 RuleHub 的原生集成（各检测组件的规则库/特征库更新统一对接本服务）：

**扫描服务（opensca_scanner，Celery 侧）**
- 配置环境变量（compose 已接线）：
  ```
  OPENSCA_RULEHUB_ENABLED=true            # 开启后 beat 用 rulehub-update 调度替代旧 libpack-refresh
  OPENSCA_RULEHUB_URL=http://rulehub:8300
  OPENSCA_RULEHUB_TOKEN=<reader-token>    # 只读拉取凭据
  OPENSCA_RULEHUB_CHANNELS=platform,trivy-db   # 可选；缺省更新全部有版本的通道
  OPENSCA_RULEHUB_CLIENT_ROOT=/opt/rulehub     # rulehub_client 代码挂载点（./rulehub 只读卷）
  ```
- 定时任务 `rulehub_update_task`（每 2 小时）在 worker 容器内经挂载的
  rulehub_client 拉取各通道最新包并**原子应用到 libpack current/**，
  各引擎取数口子（runtime_mode）在下次扫描自动生效，无需重启；
- 更新结果落 `DATA_DIR/rulehub/last-update.json`；
- 平台管理接口：
- `GET /api/rulehub/status` — 远端版本 vs 本地应用版本对比 + 更新任务状态（updateState）；
- `POST /api/rulehub/update?channels=&force=` — 管理员**人工触发**（异步执行立即返回，
    已有任务运行返回 409；进度经 status.updateState 轮询）；
  - rulehub_client CLI 支持 `--json`（每通道结果结构化输出，供程序化调用解析）。
- 未部署 RuleHub 的环境保持 `OPENSCA_RULEHUB_ENABLED=false`（默认关闭），
  旧 refresh_libpack 定时任务继续生效（兼容）。

**业务中台（spring-api，前端单一前门）**
- 配置 `opensca.rulehub.base-url` / `token`（env：`OPENSCA_RULEHUB_URL/TOKEN`）；
- `GET /api/system/rulehub/status`（仅管理员）：本地 libpack 生效信息 + 扫描服务侧
  通道版本对比 + 更新任务状态合并视图；RuleHub 下线时自动降级为本地状态展示；
- `POST /api/system/rulehub/update`（仅管理员）：**人工触发在线更新**（Web「系统设置 →
  规则库与特征库 → 在线更新」页的「立即更新 / 全部通道更新」按钮即调用此接口），
  经扫描服务异步执行，前端轮询 status 展示进度与每通道结果。

**组件节点（无 Celery 的独立部署形态）**
- 直接用 rulehub_client（§2.2），或 compose 中取消 rulehub-agent sidecar 注释。

## 4. 运维手册

### 4.0 Token 轮换（不中断服务）

同名角色可并存多个 Token：`RULEHUB_TOKENS="admin:旧token,admin:新token,scanner:旧reader,scanner:新reader"`。
轮换流程：加入新 Token → 重启服务 → 用 `/api/v1/auth/whoami` 验证新 Token →
各组件/管理员切换 → 从环境移除旧 Token → 重启。全程发布与拉取不中断。

### 4.0.1 高可用与多实例

- 默认形态（单实例）：同步任务在 API 进程内线程执行，`restart: unless-stopped` 保活；
- 多实例形态：API 与 worker 共享同一数据卷（SQLite + objects），设置
  `RULEHUB_BROKER_URL=redis://...` 后同步任务经 Celery 执行：

  ```bash
  docker compose -f docker-compose.rulehub.yml --profile worker up -d
  # 或裸机：RULEHUB_BROKER_URL=redis://redis:6379/2 python -m rulehub worker
  ```

  API 进程可水平扩展（只读流量分摊），写操作（发布）由同通道互斥锁 + 任务防重入保护。
  跨机部署需将数据卷迁移为共享存储（NFS/分布式盘），并建议"单写多读"拓扑；
  如需多写实例，应将 SQLite 换为 MySQL/PostgreSQL（Store 层为单点适配面）。

### 4.1 定时同步

服务端可用 crontab / 计划任务定时触发同步（与平台 Celery beat 的 libpack 刷新节奏一致）：

```bash
# 每 6 小时同步平台情报源与 OSV（KEV/EPSS 时效性强）
0 */6 * * * curl -s -X POST -H "Authorization: Bearer $ADMIN" http://127.0.0.1:8300/api/v1/channels/platform/sync
30 */6 * * * curl -s -X POST -H "Authorization: Bearer $ADMIN" http://127.0.0.1:8300/api/v1/channels/osv/sync
```

### 4.1.1 同步缓存与大源保护

- **条件请求缓存**（`data/http-cache/`）：同步源返回 ETag/Last-Modified，内容未变时
  服务端返回 304，重复同步不再重复拉包；网络抖动重试耗尽时降级使用缓存旧数据（可用性优先）；
- **流式下载**：OSV / MALICIOUS / semgrep-rules 等大文件分块落盘，不占大内存；
- **单文件上限**：`RULEHUB_MAX_DOWNLOAD_MB`（默认 2048MB）超限中止并清理半成品——
  防止误配超大源（OSV npm 生态 zip 可达 GB 级）写满磁盘；
- **EPSS Top N 可配**：`upstream` 里加 `"epss_top": 20000`（默认 50000）；
- `osv` 通道默认 `ecosystems: []`，请按需显式配置生态（如 `["Go", "Debian"]`）。（原 4.2，序号保持）

- `platform` 通道内容即 libpack `platform/` 目录，同步源与
  `opensca_scanner/scripts` 的 `refresh_libpack` 管线同 schema；
- 已有离线 libpack 的节点可继续使用：RuleHub 客户端应用时按通道原子替换对应子目录，
  不触碰其他文件；本地已有 `cn_vuln_db.json` 私有导入数据时，
  通过 upload 接口上传合并后的全量包即可（以服务端版本为准）。

### 4.3 trivy-db 更新链路（已接入，每日可执行）

trivy-db 为单一大文件库（~1.7GB），版本间差异即整个文件，RuleHub 对其自动
**停用增量**（变更量超过目标内容一半时拒绝生成增量并引导全量），上传/下载/
应用全程流式。标准更新流程（任一可出网的执行点）：

```bash
# ① 在可出网的容器/机器上拉取最新官方库（约 132MB 压缩层）
TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db trivy image --download-db-only
# ② 打包缓存目录（~126MB tar.gz）
tar -czf trivy-db-$(date +%Y%m%d).tar.gz -C ~/.cache/trivy db
# ③ 上传到 RuleHub（服务端流式接收，1.7GB 不占内存）
python scripts/stream_upload.py http://<rulehub>:8300 $ADMIN trivy-db \
    trivy-db-$(date +%Y%m%d).tar.gz "Trivy 官方源每日同步"
# ④ 各组件节点自动获取：平台 worker 定时任务 / 管理页「立即更新」/
#    rulehub_client update --channels trivy-db
```

`scripts/stream_upload.py`（部署包内含）为标准库流式上传工具，适用于所有
大体积通道（multipart 逐块读文件）。trivy-db 更新后各组件下次扫描自动使用
新库（trivy 检查 metadata 的 NextUpdate，未到期不重复下载）。

### 4.4 版本保留与磁盘

每通道保留最近 `RULEHUB_KEEP_VERSIONS`（默认 5）个版本的内容目录与全量包；
增量包按需生成并缓存。大体量通道（trivy-db 数百 MB）建议 KEEP_VERSIONS=3。

### 4.5 数据目录

```
$RULEHUB_DATA_DIR/
├── rulehub.db          # SQLite 元数据（WAL）
├── objects/{channel}/  # v-{version}/ 内容目录 + packages/ 更新包
└── tmp/                # 同步/上传 staging（自动清理）
```

备份策略：备份 `rulehub.db` 与 `objects/`（或仅备份各通道最新 full 包，可随时重建）。

---

## 5. 安全设计

- 双角色 Token：`admin`（发布/删除）与 `reader`（组件拉取）分离；恒定时间比较；
  **同名多 Token 并存**支持平滑轮换（见 §4.0）；弱 Token（< 16 字符）启动时告警；
- 更新包 sha256 全链路校验（服务端生成、下载响应头、客户端落地逐文件校验）；
- 通道名 / 版本号 / 包文件名白名单校验，压缩包解包防路径穿越（`..` / 绝对路径拒绝）；
- 上传大小上限 `RULEHUB_MAX_UPLOAD_MB`（默认 2048MB）；下载单文件上限
  `RULEHUB_MAX_DOWNLOAD_MB`（默认 2048MB，防误配超大源写满磁盘）；
- 同步任务防重入（同通道 409）+ 僵死任务超时懒清理（`RULEHUB_JOB_STALE_SECONDS`）；
- 部署在可信内网段，生产环境经 HTTPS 反代对外暴露：
  完整 nginx 配置（TLS 终止 + 分频限流 + 大包下载直通）见
  [deploy/nginx-rulehub.conf](deploy/nginx-rulehub.conf)。

## 6. 测试

```bash
pip install -r requirements.txt pytest httpx
python -m pytest tests -q        # 48 项：打包/存储/API/客户端端到端/认证/任务可靠性/同步缓存
```

## 7. 目录结构

```
rulehub/
├── rulehub/            # 服务端
│   ├── app.py          # FastAPI 路由与发布流程
│   ├── store.py        # SQLite 元数据（含任务历史/防重入/超时懒清理）
│   ├── packaging.py    # 清单 / 全量 / 增量打包
│   ├── syncer.py       # 上游同步器（条件缓存 / 流式下载 / 大源护栏）
│   ├── sync_job.py     # 同步任务执行体（线程与 Celery 共用）
│   ├── worker.py       # 可选 Celery worker（RULEHUB_BROKER_URL）
│   ├── publisher.py    # 版本发布、增量缓存、保留策略
│   ├── auth.py         # Token 认证（同名多 Token 轮换）
│   ├── admin_ui.py     # 内置管理页
│   └── __main__.py     # python -m rulehub serve | worker
├── rulehub_client/     # 组件侧更新代理
│   ├── updater.py      # 拉取 / 校验 / 原子应用
│   └── __main__.py     # python -m rulehub_client update|status|daemon
├── tests/              # pytest（48 项）
├── deploy/
│   └── nginx-rulehub.conf  # HTTPS 反代 + 限流配置示例
├── Dockerfile
└── docker-compose.rulehub.yml
```
