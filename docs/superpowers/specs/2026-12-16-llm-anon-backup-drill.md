# LLM 匿名化默认收紧 + 备份恢复演练（含 MinIO）

日期：2026-12-16
范围：`spring-api/`、`opensca_scanner/`（含 docker rootfs 同步副本）、`web/src/pages/AiDetection.jsx`、`scripts/backup.sh`、`docs/ops/`、`backups/drill-2026-12-16.md`
约束遵守：未启动/重启任何容器；未改任何计划任务（`OpenSCA-Daily-Backup` 保持 Disabled）；对生产库与 `opensca_opensca-minio` 卷全程只读（比对走只读连接 / `:ro` 挂载）；临时 schema 同实例创建并已 `DROP`。

---

## Task 1：LLM 外发默认收紧（数据外泄风险）

### 问题（此前审计已确认）

`AiConfigService.present()` 中 `llm_anonymize_paths` 默认 `false`：无任何显式配置时，
客户源码路径/文件名会随提示词发往外部 LLM（默认 endpoint 为境外 SaaS）。同时 Spring
的扫描派发请求模型根本没有 `anonymize_paths` 字段——即使管理员配置了该开关，也从不
下发；scanner 端请求模型默认也是 `false`。

### 改动（目标：没有任何显式配置时，路径匿名化生效）

| 位置 | 改动 |
|---|---|
| `AiConfigService.java:147` | 视图 fallback `false` → **`true`**（配置里显式存过 false 的保持 false） |
| `ScannerClient.ScannerTaskRequest` | 新增 `boolean anonymize_paths` 字段（置于 `llm_endpoint` 之后） |
| `ScanService`（唯一派发点，`:848`） | `asBoolean(aiConfig.getOrDefault("llm_anonymize_paths", true))` 透传——无配置默认 true，显式 false 原样下发 |
| scanner `service/schemas.py` `ScanRequest` | `anonymize_paths` 默认 **True**（`ScanService`/fastapi_app 的 `req.anonymize_paths` 既有透传不变） |
| scanner `service/scanner_models.py` `ScannerTaskCreateRequest` | 默认 **True**（Spring 老版本不传该字段时同样生效） |
| docker `api-deploy/rootfs/.../service/{schemas,scanner_models}.py` | 与源码副本逐字节同步 |
| `web/src/pages/AiDetection.jsx` | `EMPTY_FORM.llm_anonymize_paths` 对齐为 `true`（页面注释即"与服务端 present() 保持一致"） |

语义矩阵（两端对齐）：

| 调用方行为 | 生效值 |
|---|---|
| 无任何显式配置 | **true**（匿名化开启，路径不外发） |
| 管理员显式设 `llm_anonymize_paths=false` 并保存 | false（接受外发风险，原样透传） |
| Spring 老版本不传字段（部署不一致窗口） | scanner 默认 True 兜底 |

### 测试（TDD 红→绿）

- `AiConfigServiceTest`：+2（未配置默认 true；显式 false 保持 false）。
- `ScannerClientTest`：`sampleRequest` 增参；+1 序列化测试断言请求体含 `"anonymize_paths":true`。
- `ScanServiceDispatchConfigTest`：既有两例断言派发 `anonymize_paths=true`（配置缺省 true、复测回退 true）；+1 显式 false 透传 false。
- scanner 新文件 `tests/test_anonymize_defaults.py`：+3（两端模型默认 True；显式 False 保留）。RED 证据：默认仍为 False 时 2 failed；实现后 3 passed。

### 基线（全量门禁，本机实测）

- 后端 `mvn -B -ntp test`（JAVA_HOME=_tools\jdk-21.0.13.1+2，TMP=spring-api\target\tmp）：
  **873 run / 0 failures / 4 skipped**（基线 869 + 新增 4）。
- 扫描器 pytest（仓库根 .venv，cwd=仓库根，TMP/TEMP 在仓库外）：**2058 passed / 1 skipped / 0 failed**
  （基线 2055 + 新增 3）。
- 已知环境注意：pytest 的 cwd 必须是仓库根、TMP 必须在仓库外，否则 `test_scan_guard.py`
  的 3 个"外部路径"用例因允许根吸收 cwd/TMP 而误报（此前 spec 已记录，本次复现并按协议规避）。

---

## Task 2：备份恢复演练 + MinIO 纳入确认

### 2.1 备份内容核实

- `scripts/backup.sh`：**MySQL dump + MinIO 整卷 tar 都在备份内**（`[1/2] backup_mysql`
  → `mysql_opensca.sql.gz`；`[2/2] backup_minio` → `minio_data.tar.gz`）。
- `backups/` 现状：11 个旧目录全部无 `.complete`（早于 P2-B 标记机制）；唯一完整备份为
  **2026-12-14_110004**（dump 273KB + minio tar 5.8GB）；2026-12-15 的 tar（1.67GB）已确认
  截断不可用；`backups/.last-success` / `LAST_FAILED` 不存在。

### 2.2 真实恢复演练（生产资源零写入）

MySQL（临时 schema `opensca_restore_drill`，同 `opensca-mysql` 实例）：

- 导入 **25.4s**（RTO 实测，dump 不含 CREATE DATABASE/USE，`mysql -uroot <db>` 指定目标库）。
- 表数 **43** = dump 内 CREATE TABLE 数；现库 45 张/finding 1,677/sys_user 7 —— 差值
  （+2 表、flyway 25→33、finding +2、user +1 等）全部可由"备份时点 12-14 vs 现库"解释。
- 抽查 3 组业务行（finding id 1/800/1600、project id 1/10/20、sys_user）共同列集
  **SHA256 与现库逐字节一致**（8410CB7F…71DF9）。
- 演练后 `DROP DATABASE opensca_restore_drill` 已执行（`SHOW DATABASES` 复核仅剩 opensca）。

MinIO（解包到磁盘临时目录，不碰卷；比对经 `docker run -v opensca_opensca-minio:/from:ro` 只读）：

- 12-14 包 `tar -tzf` exit 0、**2,160 条目** —— P2-B 报告的"截断"疑虑仅适用于 12-15 包，
  12-14 包完整。解包 **26.1s**，2,159 项 / 1,085 文件 / 5.89GB。
- `opensca-artifacts` 1,043 文件 vs 生产卷 1,152（卷多 109 个 = 备份后新增，时点差）；
  抽查 2 个最大对象（~824MB / ~725MB）**SHA256 与生产卷逐字节一致**。
- **结论：MinIO 5.6GB 客户源码确实在备份里、且已验证可恢复。**

产物：`backups/drill-2026-12-16.md`（git add -f 纳入；`backups/` 整体仍被 .gitignore 忽略）。

### 2.3 脚本缺口修复（`scripts/backup.sh`）

原 MinIO 校验只在宿主机有 tar 时做 `tar tzf`，且 **gzip 流不校验、缺 tar 静默跳过**。
已改为：`gzip -t` + 无条件 `tar tzf` 双校验，缺 tar 直接判失败；任一失败整体判失败、
不写 `.complete`（与 MySQL 侧校验语义对齐）。`bash -n` 语法通过。

### 2.4 文档更新

- `docs/ops/backup-restore.md`：RTO/RPO 实测值（25.4s / 26.1s / 整体演练 ~15 分钟）+
  §6.1 新增 2026-12-16 演练记录（含发现与处置）。
- `docs/ops/delivery-readiness.md`：新增「LLM 数据外发与路径匿名化（默认行为）」小节
  ——默认开启、如何显式关闭（仅限客户明确接受外发风险，且需写入 DPA）。

### 2.5 计划任务

`OpenSCA-Daily-Backup` 全程未触碰（只读查询确认 Status=Disabled），按用户指令保持禁用。

---

## 遗留 / 关注点

1. 12-14 目录无 `.complete`：运维确认后人工补标记或重跑一次全量备份（本次不动历史产物）。
2. `.last-success` 缺失：下次备份预检回退"现有最大备份目录估算"，跑一次即恢复。
3. spec 演练用例在 PowerShell 下的坑已记录（mysql -e 多语句、Git tar 的 MSYS 转换）。
4. 备份仍同盘明文、无异地；`asset_id` 列等 12-14 后的 schema 演进在正式恢复时必须按
   §4.2 核对 flyway 版本再切流。
