# P0-4 ScanTaskReaper 恢复报告（2026-12-15）

## 结论

- 已从 `afc84ac3^` 精确恢复 `spring-api/src/main/java/com/opensca/api/scan/ScanTaskReaper.java`。
- 恢复文件为原始 154 行，git blob 哈希 `eff81b518ff3c5702eefe96fd2807e6f90d41e50`，
  与 `afc84ac3^` 中的原文件完全一致（`git hash-object` 对 `git rev-parse`）。
- **无任何适配改动**：当前 `AuditService.record` 签名仍是
  `record(String actor, String action, String targetType, String targetId, Map<String,Object> detail)`，
  与原文件使用的 5 参调用一致；其余引用的 `JdbcTemplate` / Spring 注解均未变化。
- 未修改 `web/`、`opensca_scanner/`；未构建镜像、未重启容器。
- 30 分钟超时默认值保持不变（原 javadoc 已说明依据：扫描器运行期通过 profile/progress 回调上报
  心跳，正常长扫描的 `updated_at` 会持续前移，不会被误判）。

## 恢复的行为

- `@Component`，构造器注入 `JdbcTemplate` 与 `AuditService`。
- 配置字段：`@Value("${opensca.scan.stale-minutes:30}") staleMinutes`、
  `@Value("${opensca.scan.reaper-enabled:true}") enabled`。
- `@Scheduled(fixedDelayString = "${opensca.scan.reaper-interval-ms:120000}",
  initialDelayString = "${opensca.scan.reaper-initial-delay-ms:60000}") scheduledReap()`：
  - `enabled=false` 直接返回，不访问数据库；
  - 捕获所有 `Exception` 并 `log.error`，不向外抛出；
  - 成功回收数 > 0 时 `log.warn`。
- `@Transactional int reapStaleTasks()`：
  - 查询 `scan_task` 中 `status IN ('CREATED','QUEUED','RUNNING') AND updated_at < NOW() - INTERVAL ? MINUTE`
    的记录（按 id 排序）；
  - 逐条更新为 `FAILED`，写入可读中文 `error_message`（含阈值分钟数），刷新 `updated_at`；
  - 调用 `closeRetestsOf(taskId)`；
  - 写审计 `SCAN_TIMEOUT_REAP`（targetType `scan_task`，detail 含
    `previousStatus` / `previousProgress` / `scannerTaskId` / `staleMinutes`）；
  - 返回被标记失败的任务数。
- `closeRetestsOf(long scanTaskId)`：
  - 查询该任务下 `finding_retest.status IN ('RUNNING','QUEUED','PENDING')` 的记录；
  - 更新为 `FAILED`、`result = 'UNKNOWN'`、`finished_at = NOW()`，并追加
    ` [扫描任务超时，已自动判定失败]` 到 comment；
  - 仅当 `finding_id` 与 `previous_status` 均非空时回滚 finding，且 SQL 带
    `AND status = 'RETESTING'` 护栏，不会覆盖等待期间的人工处置；
  - 写审计 `RETEST_TIMEOUT_REAP`（targetType `finding_retest`，detail 含
    `scanTaskId` / `findingId`）。

## 配置键与默认值

| 配置键 | 默认值 | 说明 |
| --- | --- | --- |
| `opensca.scan.stale-minutes` | `30` | 非终态任务超过该分钟数无更新即判失败 |
| `opensca.scan.reaper-enabled` | `true` | 回收总开关 |
| `opensca.scan.reaper-interval-ms` | `120000` | 调度间隔（每 2 分钟） |
| `opensca.scan.reaper-initial-delay-ms` | `60000` | 首次调度延迟（1 分钟） |

核查结果：

- 以上键在 `application*.yml`、`docker-compose*.yml`、`.env.example`、`docs/` 中**均无现成配置**
  （`docs/` 中仅历史缺陷记录引用 `ScanTaskReaper`）；
- 默认值来自 `@Value` 内联默认，无配置即可工作；
- 未改动 `docker-compose.yml`：spring-api 虽透传不少 `OPENSCA_*` 变量，但仓库内唯一的扫描时序配置
  `opensca.scanner.task-timeout-ms` 使用 `SCANNER_TASK_TIMEOUT_MS`（见 `application.yml` 与
  `.env.example`），并未在 compose 中透传；也不存在其他 `opensca.scan.*` / `OPENSCA_SCAN_*`
  的 compose 模式。按任务要求保持 compose 原样，仅在此报告。

## 相关代码/文档claim核对

- `CopilotTools.java:684`「超过 30 分钟无进展会被自动标记失败」：恢复 reaper 后对
  `CREATED/QUEUED/RUNNING` 成立，无需修改。
- `V17__scan_task_consistency.sql:9`「运行期的自动回收由 ScanTaskReaper 负责（默认 30 分钟无更新即判失败）」：
  恢复后成立，无需修改。
- `docs/` 中记录「已删除且未恢复」的评估文本属于历史快照，按要求不改写既有文档；本文件记录本次恢复。
- `@EnableScheduling` 已在 `OpenScaSpringApiApplication.java:9` 存在，无需改动。

## 测试证据

新增 `spring-api/src/test/java/com/opensca/api/scan/ScanTaskReaperTest.java`：

- 纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文；
- 用 Mockito `JdbcTemplate` 注入，`scan_task` 查询通过真实 `RowMapper` + mock `ResultSet` 驱动，
  所有 `update` / `queryForList` 的 SQL 与参数通过 `ArgumentCaptor` 断言；
- 6 个用例覆盖：
  1. 多个陈旧任务逐条标记 `FAILED`、中文 `error_message`、`SCAN_TIMEOUT_REAP` 审计与返回计数；
  2. 卡住复测置 `FAILED/UNKNOWN` + `finished_at` + comment 后缀；finding 回滚 SQL 带
     `AND status = 'RETESTING'` 护栏且参数为 `previous_status`；
  3. `previous_status` 为空时不更新 finding；
  4. `enabled=false` 时 `scheduledReap()` 不产生任何 JDBC/审计交互；
  5. 回收抛异常时 `scheduledReap()` 不向外抛出，且记录 ERROR 日志；
  6. 无陈旧任务时返回 0、无任何写操作与审计。

TDD 证据：

- 恢复类之前先运行 `mvn -B -ntp -Dtest=ScanTaskReaperTest test`：编译失败
  （找不到 `ScanTaskReaper`），确认测试针对缺失实现；
- 恢复原文件后同一命令：`Tests run: 6, Failures: 0, Errors: 0, Skipped: 0`，BUILD SUCCESS；
- 全量 `mvn -B -ntp test`（恢复后）：**Tests run: 774, Failures: 0, Errors: 0, Skipped: 4**，
  BUILD SUCCESS（基线 768/0/4，新增 6 个用例）。
