# 备份与恢复手册

> 最后更新：2026-12-16
> 适用部署：Docker Compose（`docker-compose.yml`），Windows + Docker Desktop / Linux 均可
> 相关脚本：`scripts/backup.sh`、`scripts/backup-daily.ps1`
> 相关文档：[TLS 启用](tls.md)、[交付就绪检查单](delivery-readiness.md)

---

## 1. 备份范围

### 1.1 实际备份的内容

`bash scripts/backup.sh`（默认 `all`）会生成一个时间戳目录 `backups/YYYY-MM-DD_HHMMSS/`：

| 内容 | 产物 | 说明 |
|---|---|---|
| MySQL 业务库 | `mysql_<库名>.sql.gz` | `mysqldump --single-transaction --routines --triggers --no-tablespaces --default-character-set=utf8mb4`，包含表结构与数据；2026-12-14 样本为 43 张表 |
| MinIO 对象存储 | `minio_data.tar.gz` | 对 MinIO 数据卷 `/data` 整卷打包（含 `.minio.sys` 与 `opensca-artifacts` 桶），包含上传的客户源码包、报告、SBOM、证据包等 |
| 执行日志 | `backups/backup.log` | 追加写入，含开始/结束时间与退出码 |
| 成功状态 | `backups/.last-success` | 记录最近一次成功备份的时间、目录、模式与字节数 |
| 失败状态 | `backups/LAST_FAILED` | 记录最近一次失败的时间、原因、退出码；下一次成功后自动清除 |
| 完成标记 | `<备份目录>/.complete` | 只有整次备份全部成功才写入；保留策略只认这个标记 |

备份产物目录 `backups/` 已加入 `.gitignore`：其中包含 `sys_user.password_hash`、业务数据与客户源码，**绝不能提交到 Git**。

### 1.2 不备份的内容（必须知情）

以下内容不在当前备份脚本范围内，恢复时需用其他方式准备或接受重建：

- **Redis**：仅缓存/队列，不备份；恢复后排队中的任务会丢失，需要重新发起。
- **RuleHub 数据**：`rulehub/data` 的 SQLite 与规则更新包不备份，可由规则中心/离线包重新同步。
- **扫描器数据与缓存**：`opensca-data` 中可重生成的扫描中间结果、`libpack`、`trivy-cache`、`osv-cache`、`appthreat-data` 不备份。
- **镜像、配置与密钥**：容器镜像、`.env`（数据库/MinIO/JWT/管理员口令等）不备份。**必须另行安全保管 `.env` 或密钥库**，否则仅恢复数据卷也无法拉起可用服务。
- **备份本身是明文的**：`minio_data.tar.gz` 与 SQL 转储未做备份加密，且当前备份与业务数据同在 D 盘。上线真实客户数据前，应至少把备份复制到独立介质/异地，并按需做静态加密与访问控制（见 [delivery-readiness.md](delivery-readiness.md)）。

> 当前状态提醒：计划任务 `OpenSCA-Daily-Backup` 由用户主动禁用（Disabled），**目前没有每日 MinIO 备份在跑**。不要自动启用；启用前先完成第 2.3 节检查单。

---

## 2. 备份执行与保留

### 2.1 手动执行

```bash
bash scripts/backup.sh              # 全部（MySQL + MinIO）
bash scripts/backup.sh mysql        # 仅 MySQL
bash scripts/backup.sh minio        # 仅 MinIO
bash scripts/backup.sh prune        # 只按 KEEP_BACKUPS 清理已标记成功的旧目录（不产生新备份）
```

Windows 计划任务实际调用包装器：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup-daily.ps1
# 或仅数据库：
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup-daily.ps1 -Mode mysql
```

### 2.2 预检、失败与保留语义

- **预检先于创建备份目录**：检查目标盘可用空间与服务健康；失败时不会留下新的时间戳目录。
  - 可用空间要求 = `max(2 × .last-success 的 bytes, MIN_FREE_MB)`；没有 `.last-success` 时用现有最大备份目录估算。`MIN_FREE_MB` 默认 2048。
  - MySQL / MinIO 容器必须处于 `running`/`healthy`；有健康检查但处于 `starting`/`unhealthy` 时拒绝备份。
- **失败必留痕**：任何失败都会写 `backups/LAST_FAILED`（`timestamp`、`reason`、`mode`、`exit_code`、`backup_dir`）并返回非 0。`backup-daily.ps1` 逐行流式写日志，不再使用 `Out-String` 缓冲全部原生输出，避免磁盘写满时真实错误被吞掉。
- **保留策略**：`KEEP_BACKUPS` 默认 7，保留最近 N 个带 `.complete` 的成功备份目录，**只在新备份成功之后**执行清理；失败时一个旧备份都不删。只认严格时间戳目录名（`YYYY-MM-DD_HHMMSS`），删除前校验真实路径仍在 `backups/` 之下，并跳过符号链接。
- **保守处理旧目录**：历史遗留目录（没有 `.complete`，包括 2026-12-15 的截断目录和若干空目录）不会被自动删除，也不计入成功数量。确认不需要后由运维手工清理，例如：
  ```bash
  # 先确认目录名与内容，再删除；不要用通配符误删有效备份
  ls -lh backups/2026-12-15_110004
  rm -rf -- backups/2026-12-15_110004
  ```
- **绝不把 2026-12-15 的 1.6GB MinIO 包当可用备份**：`gzip -t` 实测 `unexpected end of file`（正常 2026-12-14 约 5.5GB，`gzip -t` 通过）。

### 2.3 定时任务重新启用 runbook（当前任务保持禁用）

> 仅在负责人明确同意后执行；不要在修复/演练准备完成前启用。

启用前逐项确认：

1. **备份盘空间**：D 盘可用空间满足 `max(2 × 上次成功备份大小, 2048MB)`。当前基线约 5.5GB，建议至少 11GB 可用；先处理 2026-12-15 等无效/旧目录释放空间。
2. **服务健康**：Docker Desktop 运行中，`docker compose ps` 中 `mysql` 与 `minio` 均为 healthy。
3. **手工跑通一次完整备份**：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup-daily.ps1
   ```
   检查退出码为 0、`backups/backup.log` 末尾 `退出码 0`、新目录同时有 `mysql_*.sql.gz` 与 `minio_data.tar.gz` 且大小为正常量级（参考约 5.5GB）、新目录有 `.complete`、`backups/.last-success` 已更新、`backups/LAST_FAILED` 不存在。
4. **校验新备份并做恢复演练**：按第 4、5 节验证新备份可导入/可解包（至少完成 MySQL 临时库导入与 MinIO 样本对象校验）。
5. **确认任务动作未变**：
   ```powershell
   schtasks /query /tn "OpenSCA-Daily-Backup" /fo LIST /v
   ```
   确认 `Task To Run` 仍指向 `scripts\backup-daily.ps1`，`Status` 为 `Disabled`。
6. **启用任务**（明确决定后再执行）：
   ```powershell
   schtasks /change /tn "OpenSCA-Daily-Backup" /enable
   ```
7. **启用后验证**：`schtasks /query /tn "OpenSCA-Daily-Backup" /fo LIST /v` 状态变为 `Ready`；在下一次计划时间后检查 `backups/backup.log`、`.last-success`、`.complete`，若有失败立即查看 `LAST_FAILED` 的 `reason`。必要时可在启用后用 `Start-ScheduledTask -TaskName "OpenSCA-Daily-Backup"` 手动触发一次。
8. **回滚/停用**：如需再次停用，使用 `schtasks /change /tn "OpenSCA-Daily-Backup" /disable`，并记录原因。禁用期间提醒业务方 MinIO 无自动备份。

Linux/cron 示例（保留 `KEEP_BACKUPS` 而不是按天数）：

```cron
30 3 * * * cd /opt/opensca && KEEP_BACKUPS=7 bash scripts/backup.sh >> backups/cron.log 2>&1
```

---

## 3. 恢复前准备（通用）

1. **确认恢复点**：选择带 `.complete` 的目录，优先看 `backups/.last-success` 指向的目录；不要只看目录最新，失败目录可能更新。
2. **校验包完整性**（大包需要几分钟）：
   ```bash
   gzip -t backups/<时间戳>/mysql_<库名>.sql.gz
   gzip -t backups/<时间戳>/minio_data.tar.gz
   # MinIO 也可列出条目数确认可读（2026-12-14 样本 2160 条）
   tar tzf backups/<时间戳>/minio_data.tar.gz | wc -l
   ```
3. **准备配置与密钥**：恢复所需 `.env`（MySQL/MinIO/JWT/管理员口令、`RULEHUB_*` 等）不在备份内，需从安全保管处取得并与备份版本匹配。
4. **停止写入**：恢复 MySQL/MinIO 前先停应用容器，避免恢复期间继续写库/写对象：
   ```bash
   docker compose stop web spring-api api worker beat training-worker
   ```
   如需恢复 MinIO，再停止 `minio`；如需替换 MySQL 数据卷，再停止 `mysql`。不要停 `redis` 除非确实要清空队列。
5. **保留现场**：如果盘空间允许，先对手头当前数据再做一次临时备份/卷快照（或至少确认现有备份可用），以便恢复失败时回退。空间不足时先处理无效旧备份目录，不要覆盖唯一可用备份。
6. **一致性**：MySQL 与 MinIO 应尽量来自同一时间戳目录，避免库中对象 key 与对象存储内容错位。

---

## 4. MySQL 恢复

### 4.1 恢复演练（先导入临时库，不改生产库）

以下命令均在仓库根目录执行。临时库需要 root 权限（`MYSQL_ROOT_PASSWORD` 来自容器环境，不落命令行）：

```bash
# 1) 建临时库
docker compose exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -e "DROP DATABASE IF EXISTS opensca_restore_check; CREATE DATABASE opensca_restore_check CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"'

# 2) 导入最新可用备份（转储不含 CREATE DATABASE/USE，需显式指定目标库）
gzip -dc backups/<时间戳>/mysql_<库名>.sql.gz | \
  docker compose exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot --default-character-set=utf8mb4 opensca_restore_check'

# 3) 校验表数量（2026-12-14 样本为 43）
docker compose exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -N opensca_restore_check -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE();"'

# 4) 校验关键表行数（按需增删；与恢复前生产库/备份记录对比）
docker compose exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -N opensca_restore_check -e "SELECT (SELECT COUNT(*) FROM sys_user) AS sys_user, (SELECT COUNT(*) FROM project) AS project, (SELECT COUNT(*) FROM finding) AS finding, (SELECT COUNT(*) FROM report) AS report, (SELECT COUNT(*) FROM audit_log) AS audit_log;"'

# 5) 演练结束后清理临时库
docker compose exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -e "DROP DATABASE opensca_restore_check;"'
```

补充核对：`information_schema.tables.table_rows` 对 InnoDB 是估算值；关键表请用上面的精确 `COUNT(*)`。也可在恢复前先查生产库对应计数，恢复后逐项对齐。

### 4.2 生产恢复

> 仅在第 4.1 节演练通过、并确认停机窗口后执行。

```bash
# 1) 已停应用写入（见第 3 节）
# 2) 导入生产库（脚本使用容器内 MYSQL_USER/MYSQL_PASSWORD/MYSQL_DATABASE）
gzip -dc backups/<时间戳>/mysql_<库名>.sql.gz | \
  docker compose exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_PASSWORD" mysql -u"$MYSQL_USER" --default-character-set=utf8mb4 "$MYSQL_DATABASE"'

# 3) 启动应用并观察日志
docker compose start mysql
docker compose start spring-api api worker beat training-worker web
docker compose ps
docker compose logs --tail=100 spring-api api worker
```

注意事项：

- 逻辑转储不包含 `CREATE DATABASE`；目标库需已存在。它也不会删除备份之后新建、但转储中不存在的表；若要求严格回到备份时点，优先恢复到全新库/卷后再切换。
- 恢复后先核对 `flyway_schema_history` 与该备份对应的应用版本，避免用新版本代码连接旧结构（或反之）。
- 若是在全新实例上恢复，需要确认 `MYSQL_USER` 对目标库有权限（可以 root 重新授权），并保持 `.env` 中的口令一致。
- 表结构/数据变更可能影响应用缓存；如有必要清理 Redis，但会丢失未完成队列，需评估。

验证：`docker compose ps` 健康检查通过、`/api/health` 返回正常、能登录、项目/资产/风险/报告页面数据与预期一致、审计日志可查询。

---

## 5. MinIO 恢复

MinIO 备份是数据卷 `/data` 的 tar 包，包含桶 `opensca-artifacts` 以及 MinIO 元数据 `.minio.sys`。

### 5.1 恢复步骤（覆盖式）

```bash
# 1) 停写并记录 MinIO 容器 ID（compose ps 默认只列运行中的容器）
docker compose stop web spring-api api worker beat training-worker
MINIO_CID=$(docker compose ps -q minio)
docker compose stop minio

# 2) 把备份解回 /data（使用离线包中必备的 nginx:1.27-alpine 作为 tar 工具镜像）
docker run --rm -i \
  --volumes-from "$MINIO_CID" \
  --entrypoint tar \
  public.ecr.aws/docker/library/nginx:1.27-alpine \
  xzf - -C /data < backups/<时间戳>/minio_data.tar.gz

# 3) 启动 MinIO 与应用
docker compose start minio
docker compose start spring-api api worker beat training-worker web
docker compose ps
```

注意：

- 覆盖式恢复会覆盖同名对象，但**不会删除**备份之后新增的对象；若要求严格回滚，建议先创建新卷恢复到新卷，再切换 compose 中 `minio` 的数据卷（维护窗口内操作，切换前备份原卷）。
- `--volumes-from` 使用停止前捕获的容器 ID；容器被删除后需改用实际数据卷名。
- 恢复操作本身需要临时容器（`docker run`），应在维护窗口执行并确认镜像已在本地/可拉取。

### 5.2 验证

```bash
# MinIO 服务健康（宿主机回环端口 9002 为 S3 API，9001 为控制台）
docker compose ps minio
curl -fsS http://127.0.0.1:9002/minio/health/live

# 卷内数据规模（参照备份前 /data 约 5.6GB）
docker run --rm --volumes-from "$MINIO_CID" \
  --entrypoint sh public.ecr.aws/docker/library/nginx:1.27-alpine \
  -c 'du -sh /data/opensca-artifacts; find /data/opensca-artifacts -type f | wc -l'
```

应用级验证（更重要）：

1. 用管理员登录业务系统，打开历史项目/报告/SBOM/证据包，抽查可下载且内容非空（建议覆盖 `customer-reports`、`composite-reports`、`reports` 等目录下的样本）。
2. 在 MinIO 控制台（`http://127.0.0.1:9001`）查看 `opensca-artifacts` 桶的对象数量/目录，与备份前记录对比，并核对关键 key 是否存在。
3. 数据库 `report` / `sbom_record` 等记录中的对象 key 与 MinIO 对象一致性抽查；若出现“行存在但下载 404”，优先检查 MinIO 恢复是否完整、以及 MySQL 与 MinIO 是否来自同一时间点。

RTO/RPO（2026-12-16 首次真实演练已实测，见 `backups/drill-2026-12-16.md` 与第 6.1 节）：

- **RPO**：每日 11:00（按现有任务计划）一次自动备份，业务数据 RPO 约 24 小时；`OpenSCA-Daily-Backup` 当前为 Disabled，禁用期间 MinIO/全量备份 RPO 不可保证。另有独立的每日 MySQL 备份任务（不在本手册脚本内），可降低数据库 RPO，但 MinIO 仍依赖本备份。
- **RTO（实测 2026-12-16）**：MySQL 恢复导入 **25.4 秒**（1,675 行级库，临时 schema 实测）；MinIO 5.4GiB 包解包 **26.1 秒**（磁盘临时目录实测）；含校验的整体演练约 15 分钟。此为数据层耗时，不含停应用/切库切卷人工作业——原目标（MySQL 15–30 分钟、MinIO 30–60 分钟、整体 1–2 小时）保持为含作业与验证的保守承诺。

---

## 6. 恢复演练记录与周期

### 6.1 演练记录

#### 2026-12-16 真实恢复演练（首次，手动执行，不碰生产资源）

- 演练对象：`backups/2026-12-14_110004`（最新完整备份）；全程未停/未重启任何容器，
  未写 `opensca` 生产库与 `opensca_opensca-minio` 卷（比对经只读连接与 `:ro` 挂载）。
- **MySQL**：dump 导入同实例临时 schema `opensca_restore_drill`（dump 不含
  CREATE DATABASE/USE，用 `mysql -uroot <db>` 指定目标库）。导入 **25.4 秒**；
  表数 43 = dump 内 CREATE TABLE 数；finding/sys_user/project/report/audit_log
  行数与现库差值全部可由备份时点解释；抽查 3 组业务行（finding id 1/800/1600、
  project id 1/10/20、sys_user）内容 **SHA256 与现库逐字节一致**。演练后已 `DROP`。
- **MinIO**：5.4GiB tar（2,160 条目，`tar -tzf` exit 0，无截断——P2-B 记录的截断
  问题仅存在于 2026-12-15 包）解包到磁盘临时目录，**26.1 秒**；解出 1,085 个文件
  （`opensca-artifacts` 1,043 个 + `.minio.sys`）；抽查 2 个最大对象（~824MB/~725MB）
  **SHA256 与生产卷（只读挂载）逐字节一致**。证实 5.6GB 客户源码确实在备份内且可恢复。
- **发现与处置**：① `scripts/backup.sh` MinIO 校验缺口已修（`gzip -t` + 无条件
  `tar tzf` 双校验，缺 tar 判失败，任一失败不写 `.complete`）；② 12-14 目录无
  `.complete`（早于标记机制，建议人工补标或重跑全量）；③ `.last-success` 缺失
  （下次备份回退估算预检，跑一次即恢复）。详见 `backups/drill-2026-12-16.md`。

#### 2026-12-15 干跑（只读，不启动容器、不改库）

本次在 P2-B 任务约束下**没有执行真实 MySQL 导入或容器级恢复**（禁止启动容器/修改数据库），已完成内容级校验：

| 备份 | 校验结果 |
|---|---|
| `backups/2026-12-14_110004` | MySQL：`gzip -t` 通过，解压后 2,768,284 字符，43 张表、38 条 `INSERT`（覆盖 37 张表），含 `-- Dump completed on 2026-12-14 11:00:12` 结尾；MinIO：`gzip -t` 通过，`tar tzf` 列出 2,160 个条目，含 `.minio.sys` 与 `opensca-artifacts` |
| `backups/2026-12-15_110004` | MinIO：`gzip -t` 失败（`unexpected end of file`），与 `write /dev/stdout: There is not enough space on the disk` 日志一致，**不可作为恢复点**；MySQL 转储本身完整但缺少可用的 MinIO 配套包 |
| 备份脚本成功路径 | 以 `BACKUP_ROOT` 指向临时目录执行 `bash scripts/backup.sh mysql`（仅读取现有 MySQL，未启动容器/未修改数据库）：退出码 0，生成 dump、`.complete`、`.last-success`，gzip 校验通过 |
| 演练替代方案 | 已有内容级校验不能替代真实导入；首次恢复演练请按第 4.1 节导入临时库，并记录表数、关键表行数与耗时 |

### 6.2 演练周期

- 首次交付前：必须完成一次 MySQL 临时库导入 + MinIO 恢复演练，并记录命令、备份时间戳、表数/行数、耗时、结果。
- 之后每季度或每次数据库大版本/表结构/备份脚本变更后重复；保留恢复演练记录。
- 演练结果异常（例如表数不符、关键表行数为 0、MinIO 对象缺失）时，不得启用定时备份任务，先定位备份问题。
