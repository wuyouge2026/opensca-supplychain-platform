# P2-B 运维加固实施报告（2026-12-15）

## 状态与范围

- 状态：已完成；未启动/重建任何容器，未修改数据库，未改动任何 Windows 计划任务。`OpenSCA-Daily-Backup` 经只读查询确认仍为 **Disabled**。
- 负责范围：`nginx.conf`、`scripts/`、`deploy/`、`docs/`、`docker-compose*.yml`；未触碰 `spring-api/`、`web/`。
- 并行依赖：`/actuator/prometheus` 由后端子任务在 Spring 应用中暴露；本任务只配置抓取与监控 profile。

## 变更清单

### A. 备份脚本加固

文件：`scripts/backup.sh`、`scripts/backup-daily.ps1`

- **预检**：创建时间戳目录前，检查备份盘可用空间（`max(2 × .last-success.bytes, MIN_FREE_MB)`，`MIN_FREE_MB` 默认 2048；无 `.last-success` 时用现有最大备份目录估算）以及 MySQL/MinIO 容器健康（未运行或非 healthy/running 拒绝备份）。
- **保留**：`KEEP_BACKUPS` 默认 7，只保留带 `.complete` 的成功备份目录，只在新备份成功后清理；失败不删旧备份；只认严格时间戳目录，跳过符号链接，删除前强制校验解析路径位于备份根目录内。旧版无 `.complete` 目录（含 2026-12-15 截断目录）不被计数也不自动删除。
- **状态标记**：成功写入目录内 `.complete` 与 `backups/.last-success`（含时间戳、模式、目录、字节数）并清除 `LAST_FAILED`；失败由 `fail`/ERR/EXIT trap 写 `backups/LAST_FAILED`（timestamp/reason/mode/exit_code/backup_dir）并返回非 0。
- **日志/失败透传**：`backup-daily.ps1` 去掉 `& $bash ... 2>&1 | Out-String`，改为逐行流式追加 UTF-8 日志；原生命令执行期间 `$ErrorActionPreference='Continue'`，避免 stderr 触发 NativeCommandError 中断后丢失真实错误；包装器自身失败（如找不到 bash）补写 `LAST_FAILED`，并保留 bash 已写的更具体原因。
- **任务保持禁用**：未执行 `schtasks /change`；重新启用流程写入 `docs/ops/backup-restore.md` 第 2.3 节与本报告。

### B. 恢复手册与演练

- 新增 `docs/ops/backup-restore.md`：明确备份 MySQL（表结构与数据）与 MinIO（整卷 `/data`，含 `opensca-artifacts` 桶）实际内容；列出未备份项（Redis、RuleHub、缓存、`.env`/密钥、镜像）及明文化风险（同盘、未加密、无异地）。
- 包含 MySQL 恢复（先临时库 `opensca_restore_check`，再生产库）、MinIO 恢复（捕获容器 ID、停写、tar 解回 `/data`、应用级验证）、校验步骤、RTO/RPO 目标与恢复演练记录模板。
- 新增 `docs/ops/delivery-readiness.md`：数据留存位置、对象存储访问面、DPA/SLA/保留策略客户确认清单。
- 本次约束下未执行真实导入/容器级恢复演练（禁止启动容器、禁止修改数据库）；已完成只读内容级校验，见“验证证据”。

### C. TLS

- `nginx.conf`：移除被注释的 443/TLS 块，替换为指向模板/文档的说明；生效的 `listen 80` server 保持不变。
- 新增 `deploy/tls/nginx.tls.conf.example`：完整可替换的 80→443 重定向 + 443 TLS server（TLS1.2/1.3、HSTS、原有安全头、`/api` 与 `/s3` 反代、SPA 路由），占位域名 `scan.example.com`。
- 新增 `scripts/enable-tls.ps1`：校验域名，调用 Git 自带 openssl 生成自签证书到 `deploy/tls/certs/opensca.crt|key`（支持 `-Force` / `-SkipCert`），并用模板渲染 `deploy/tls/nginx.tls.conf`，打印挂载/验证/回滚命令。脚本为 UTF-8 BOM，兼容 Windows PowerShell 5.1。
- 新增 `deploy/tls/docker-compose.tls.yml`：可选覆盖层，用 `!override` 替换 web 的 volumes/ports，挂载渲染后的配置与证书并开放 443；基础 `docker-compose.yml` 不加载它，HTTP 部署不受影响。
- 新增 `docs/ops/tls.md`：自签 vs CA 证书、启用/验证/回滚、HSTS/重定向、续期说明。
- `.gitignore` 增加 `deploy/tls/certs/` 与 `deploy/tls/nginx.tls.conf`，避免私钥与本地渲染配置入库。

### D. 监控

- `deploy/monitoring/prometheus.yml`：移除失效/无 exporter 的目标（`api:8000/metrics`、`worker:8001/metrics`、`postgres:9187`、`redis:9121`、无认证的 MinIO 指标），保留并修正 `opensca-spring-api` 抓取 `spring-api:8080` 的 `/actuator/prometheus`，增加 Prometheus 自身抓取；service 名与端口已对照 `docker-compose.yml`（容器内 8080，宿主机映射 9000）。
- `docker-compose.yml`：新增 `opensca-prometheus:` 卷与 `prometheus` 服务，`profiles: ["monitoring"]`、镜像 `prom/prometheus:v2.55.1`、挂载 `deploy/monitoring/prometheus.yml`、端口仅绑定 `127.0.0.1:9090`；未添加 Grafana。未启动该服务。

## 验证证据

| 验证项 | 命令/方法 | 结果 |
|---|---|---|
| bash 语法 | `bash -n scripts/backup.sh` | 通过 |
| PS 语法（5.1） | `[Parser]::ParseFile` 检查两个 `.ps1` | 通过（两个脚本均带 UTF-8 BOM） |
| 保留策略 | 临时根目录中 4 个时间戳目录（3 个 `.complete`、1 个无标记）+ 1 个符号链接，`KEEP_BACKUPS=2 backup.sh prune` | 删除最旧 1 个完成目录，保留最新 2 个完成目录、无标记目录和符号链接；退出 0 |
| 磁盘预检 | 临时 `.last-success` 写入超大 bytes 后执行 `mysql` 模式 | 退出 1，报“备份盘空间不足…未生成新的备份目录”，`LAST_FAILED` 已写，未创建时间戳目录 |
| 服务预检/失败标记 | 临时 `BACKUP_ROOT` + 不存在的 `COMPOSE_FILE` 执行 `mysql` 模式 | 退出 1，`LAST_FAILED` 写 `reason=mysql 服务未运行…`，无时间戳目录 |
| 成功路径（只读） | `BACKUP_ROOT=<临时目录> bash scripts/backup.sh mysql`（仅 `mysqldump` 读取现有 MySQL，未启动容器/未改库） | 退出 0，生成 dump + `.complete` + `.last-success`；`gzip -t` 通过（脚本内置）；临时目录验证后清理 |
| 包装器流式日志 | 临时仓库副本 + 假 `backup.sh`：成功输出中文、失败输出 stderr 并退出 7 | 成功退出 0 且日志中文正常；失败退出 7、stderr 保留、无标记时包装器补写 `LAST_FAILED(exit_code=7)` |
| TLS 脚本 | 临时 `-OutDir`、`-Hostname ops-test.example.com -Force` | 退出 0；生成约 1.2KB 证书 + 1.7KB 私钥；`openssl x509` 显示 CN/SAN 为 `ops-test.example.com`；渲染配置无占位符、含 `http2 on;` 与 7 处 HSTS；测试产物已清理 |
| Compose 配置 | `docker compose config --quiet`、`--profile monitoring config --quiet`、`-f docker-compose.yml -f deploy/tls/docker-compose.tls.yml config --quiet` | 全部退出 0；解析确认 prometheus 服务在 monitoring profile、TLS 覆盖层挂载 tls 配置/证书并映射 80/443 |
| Prometheus YAML | Python `yaml.safe_load` | 通过；job 仅为 `opensca-spring-api`（`spring-api:8080` `/actuator/prometheus`）与 `prometheus` |
| MySQL 备份内容 | 只读解析 `backups/2026-12-14_110004/mysql_opensca.sql.gz` | gzip 通过；43 张表、38 条 INSERT（37 张表有数据）、含 Dump completed 2026-12-14 11:00:12 |
| MinIO 备份内容 | `gzip -t` / `tar tzf` 2026-12-14 与 2026-12-15 包 | 12-14：gzip 通过、tar 列出 2160 条、含 `.minio.sys` 与 `opensca-artifacts`；12-15：`gzip: unexpected end of file`（确认截断，不可用于恢复） |
| 计划任务 | `schtasks /query /tn "OpenSCA-Daily-Backup" /fo CSV /v` | `Status=Disabled`、`Scheduled Task State=Disabled`、`Last Result=1`；未修改 |

**未做**：真实 MySQL 临时库导入/容器级恢复演练（任务约束禁止启动容器与数据库变更）；nginx 实际加载 443 配置（禁止重建容器）；Prometheus 启动抓取（禁止启动容器）。以上均在文档中给出运维可执行命令与验证点。

## 重新启用每日备份的 runbook（本次不执行）

1. 负责人确认启用；确认 D 盘可用空间满足 `max(2× 上次成功备份, 2048MB)`（当前基线约 5.5GB，建议 ≥11GB），先清理无效/截断的 2026-12-15 目录与旧空目录。
2. 确认 Docker Desktop 运行、`docker compose ps` 中 `mysql`/`minio` healthy。
3. 手工执行 `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup-daily.ps1`，确认退出码 0、日志末尾退出码 0、新目录有 dump + minio tar + `.complete`、大小正常、`.last-success` 更新、无 `LAST_FAILED`。
4. 对新备份完成一次真实恢复演练（`docs/ops/backup-restore.md` 第 4.1 与第 5 节），核对表数/行数/对象可访问性。
5. 确认任务动作未变：`schtasks /query /tn "OpenSCA-Daily-Backup" /fo LIST /v`。
6. 启用：`schtasks /change /tn "OpenSCA-Daily-Backup" /enable`。
7. 启用后确认状态 `Ready`，观察下一次执行结果；失败查看 `backups/backup.log` 与 `backups/LAST_FAILED`。
8. 再次停用：`schtasks /change /tn "OpenSCA-Daily-Backup" /disable`。

## 剩余风险/后续项

- 备份仍与业务同盘（D:）、未加密、无异地；单机 MySQL/MinIO 无高可用。交付真实客户数据前需补异地+加密方案。
- `OpenSCA-Daily-Backup` 仍禁用，MinIO 当前无自动备份；2026-12-15 截断目录仍留在磁盘（保留策略不会自动删除，需人工确认后清理）。
- 真实恢复演练尚未执行，RTO/RPO 为估算；首次演练后需更新文档中的实测值。
- 旧版无 `.complete` 的备份目录（包括 2026-12-14 完整备份）不会被新保留策略计数/删除，需运维人工标记或清理。
- Token/密钥、`.env`、TLS 私钥不进入备份；必须另行安全保管。
- 监控依赖后端子任务把 `prometheus` 加入 `management.endpoints.web.exposure.include`（保留 `health`），并确认 `/actuator/prometheus` 不被安全策略拦截；离线环境需预置 `prom/prometheus:v2.55.1` 镜像。
- TLS 启用需运维在维护窗口重建 web 容器并实测 nginx 配置/证书链；自签证书仅用于测试。
