# 复测执行与仓库扫描能力恢复报告（2026-12-15）

## 1. 背景与范围

`afc84ac3` 误删了 `spring-api` 中约 5312 行代码，其中包含完整的「复测执行」与「按仓库扫描」
能力。本次仅恢复 **backend（`spring-api/`）** 的这两条能力及其直接依赖的扫描请求字段；
未触碰 `web/` 与 `opensca_scanner/`，未新增数据库迁移（V16/V18/V26 等已存在且已应用）。

恢复基线：`26d21d94`（复测/仓库扫描实现）与 `3891291b`（仓库扫描自动登记复测），
按当前 HEAD（客户维度、`asset_id`、per-engine selection、权限注解、扫描归档、分页等）适配，
不是整文件照搬。

## 2. 恢复内容（文件 + 方法）

### `spring-api/src/main/java/com/opensca/api/finding/FindingService.java`

- 恢复 `ObjectProvider<ScanService>` 注入（避免 `FindingService` ↔ `ScanService` 循环依赖）；
  保留 5 参构造函数兼容既有测试/调用方，新增带 `@Autowired` 的 6 参构造函数。
- `submitRetest`：进行中复测拦截、写入 `finding_retest.previous_status`、有基线任务时调用
  `ScanService.createRetestTask`、回写 `scan_task_id/status/comment`、仅在真正派发成功
  （`RUNNING`）时置 finding 为 `RETESTING`，否则还原 `previous_status`，审计 `RETEST_FINDING`。
- `resolveRetestsForScan`：读取该任务待处理复测（`CREATED/RUNNING`），与基线 finding 比对
  （同组件名忽略大小写；`rule_id` 双方非空时比 `rule_id`，否则比标题；**不比版本**），
  写 `result=FIXED/STILL_PRESENT`、`status='DONE'`、`finished_at`、comment，
  更新 finding 状态，审计 `RETEST_RESOLVED`。
- `failRetestsForScan`：标记复测 `FAILED`、还原 `previous_status`、写 `finished_at`，
  审计 `RETEST_FAILED`。
- `bindRetestsToScan`：仓库扫描自动复测只登记绑定（`INSERT ... SELECT` 取 `previous_status`），
  不派发新扫描，finding 置 `RETESTING`，等待统一收口。
- 辅助：`insertRetestRow`、`rejectIfRetestInFlight`、`retestDetail`、`pendingRetests`、
  `findingsOfScan`、`baselineOf`、`sameIssue`、`restoredStatus`、`nvl`、`FindingRow`、
  `PendingRetest`。
- `FindingDto.RetestDto` 恢复 `result` 字段；`attachReviewsAndRetests` 查询列补 `result`；
  `retestMapper` 映射 `result`。
- 预览扫描过滤：`listFindings` 在 **未传 `scanTaskId`** 时追加 `PREVIEW_EXCLUDE_SQL`
  （`dispatch_json.preview` 为 true 的发现不进入默认风险列表）；显式按 `scanTaskId`
  查看某次扫描时不过滤。详见第 4 节。

### `spring-api/src/main/java/com/opensca/api/scan/ScanService.java`

- `createRetestTask(long sourceTaskId)`：租户内加载源任务、校验已结束（COMPLETED/FAILED/CANCELLED）、
  要求 `input_object_key` 或 `dispatch_json.repoUrl` 至少一个存在；复用源任务的
  formats/reportTemplate/enableAi/detectors/DAST/仓库来源/IAST/fuzzing/scanScope/enabledEngines，
  调 `createAndDispatch` 派发新任务，返回 `RetestDispatch(task, configRecorded)`。
- `persistDispatchConfig`：每次 `createAndDispatch` 都写 `scan_task.dispatch_json`，
  含 reportTemplate、enableAi、detectors/flags、enabledEngines、DAST、repoUrl/repoBranch、
  IAST、fuzzing、scanScope；**不写 llm key/endpoint/模型路径等密钥**（派发时重新解析）。
- `applyCallback` after-commit 钩子：`COMPLETED` 时先 `autoBindRetestsForRepoScan(task)`，
  再 `findingService.resolveRetestsForScan(task.id())`；`FAILED/CANCELLED` 时
  `findingService.failRetestsForScan(task.id(), error)`。通过
  `scheduleAfterCommit`（`TransactionSynchronizationManager`）注册，每个动作独立
  try/catch + 日志，避免收口失败回滚 findings 入库。
- `autoBindRetestsForRepoScan`：仅对仓库扫描生效，取同项目 + 同仓库 + 同分支的上一次
  COMPLETED 任务（`id < 当前任务`），把其未关闭（`LOWER(status) NOT IN ('fixed','closed')`）
  的 finding 绑定到本次扫描。
- `createRepoTask(ScanController.CreateRepoScanRequest)`：`repoUrl` 必填、`projectId` 必填、
  项目归属/租户校验、每项目仓库扫描配额（`MAX_REPO_SCANS_PER_PROJECT = 2`，超限 429）、
  以空 `input_object_key` + `repoUrl/repoBranch` 派发、`preview` 写入 `dispatch_json.preview`。
- `requireRepoScanQuota`、`requireUploadScanQuota`
  （`MAX_UPLOAD_SCANS_RUNNING = 3`，恢复 A-06 平台级上传配额并在 `createTask`/`createObjectTask`
  入口调用）、`markPreviewIfNeeded`、`dispatchFieldOf`、`loadRetestSource`、`dispatchFlags`、
  `dispatchEngines`、`asMap`、`scheduleAfterCommit`、`runQuietly` 等辅助。
- `createAndDispatch` 扩展并恢复向 scanner 传递：
  `dast_url/dast_path/repo_url/repo_branch/enable_iast/iast_path/iast_report_path/
  enable_fuzzing/fuzzing_path/fuzzing_corpus_path/scan_scope`（同时保留 HEAD 的
  `enabled_engines`、`enable_misconfig_check`、客户会话项目归属校验与脱敏失败信息）。

### `spring-api/src/main/java/com/opensca/api/scan/ScanController.java`

- 新增 `POST /api/scans/repo`（JSON）→ `createFromRepo`，调用 `createRepoTask`；
  权限注解使用当前 HEAD 体系的 `@RequirePermission("scan:create")`（旧代码尚无权限体系）。
- 新增 `CreateRepoScanRequest` record（repoUrl、repoBranch、flags、DAST/IAST/fuzzing、
  enabledEngines、scanScope、preview 等）。
- multipart `create` 补回 `dastUrl/dastPath/enableIast/iastPath/iastReportPath/
  enableFuzzing/fuzzingPath/fuzzingCorpusPath/scanScope` 可选参数；`CreateScanRequest`、
  `CreateObjectScanRequest` 补回对应字段，并保留旧参数数量的兼容构造函数。

### `spring-api/src/main/java/com/opensca/api/scanner/ScannerClient.java`

- `ScannerTaskRequest` 恢复 `dast_url/dast_path/repo_url/repo_branch/enable_iast/iast_path/
  iast_report_path/enable_fuzzing/fuzzing_path/fuzzing_corpus_path/scan_scope` 字段
  （与扫描器 `scanner_models.py` 契约一致；当前 HEAD 的 `enable_misconfig_check`、
  `enabled_engines` 保留）。

### 测试

恢复并适配：

- `FindingServiceRetestTest`（8）
- `FindingRetestResolutionTest`（12）
- `FindingAutoRetestBindTest`（3）
- `ScanServiceRepoScanGuardTest`（5，新增缺少 projectId 经 `ApiExceptionHandler` 映射 400 的断言）
- `ScanServiceUploadQuotaTest`（2）

新增：

- `ScanServiceDispatchConfigTest`（2）：dispatch_json 落库且不含密钥；复测复用引擎/仓库/DAST 配置。
- `ScanServiceRetestCallbackTest`（2）：扫描成功/失败只在事务提交后触发复测收口。
- `ScannerClientTest` 增加仓库来源字段序列化用例；`ScanControllerEngineSelectionTest`、
  `PermissionAnnotationCoverageTest`（写端点基线 25 → 26，新增 `ScanController#createFromRepo`）适配。

## 3. 因 HEAD 分叉所做的适配

1. **FindingService 构造**：当前 HEAD 多出 `CustomerScope`，保留其注入；用 `ObjectProvider<ScanService>`
   延迟获取扫描服务，旧 5 参构造保留给既有测试/调用方，6 参构造标注 `@Autowired`。
2. **rule_id 取数**：`findingsOfScan`/`baselineOf` 使用 V18 的 `finding.rule_id` 列，
   并以 `raw_json ->> '$.rule_id'` 兜底历史行（旧实现只读 raw_json）。
3. **扫描创建通道**：当前 HEAD 已加入 `enabledEngines`、客户会话项目归属校验
   （`requireOwnedProjectForSession`）、`AssetService` 等，恢复代码全部沿用当前入口；
   `createRepoTask` 复用 `requireOwnedProjectForSession` 而非旧 `requireOwnedProject`。
4. **Dispatch 配置**：除旧字段外，额外持久化/还原 `enabledEngines`，避免原任务按引擎勾选、
   复测退化为全部引擎造成判定口径不一致。
5. **AI 默认值/失败脱敏**：保留 HEAD 的 `/models/fine-tuned` 回退语义和
   `dispatchFailureMessage` 脱敏，不覆盖为旧实现。
6. **权限体系**：旧 `ScanController` 无权限注解；新 `/repo` 端点使用当前 HEAD 的
   `scan:create` 权限码，并同步更新权限覆盖测试基线。
7. **请求字段兼容**：恢复 `CreateScanRequest`/`CreateObjectScanRequest`/扫描请求的旧字段时，
   保留当前字段顺序与旧构造重载，避免破坏既有 Java 调用方。

## 4. 预览扫描过滤（PREVIEW_EXCLUDE_SQL）的选择

- 旧代码在 `FindingService` 的列表与统计中均按决定 7 排除预览扫描。当前 HEAD 已不存在
  旧的分页列表/`stats()` 实现（属于另一批被删能力，不在本次范围）。
- 因此**只在当前存在的 `listFindings`** 中恢复过滤：`scanTaskId == null` 时追加
  `PREVIEW_EXCLUDE_SQL`；显式传 `scanTaskId`（查看某次扫描详情）时不过滤。
- 风险权衡：该 SQL 依赖 MySQL 的 `JSON_EXTRACT/JSON_UNQUOTE`（与仓库配额、自动复测查询同风格），
  单元测试为纯 Mockito，不连真实 MySQL；需在端到端验证中确认 JSON 函数行为。
  不恢复旧的 `stats()` 接口，避免在 HEAD 上重新引入未要求的分页/统计契约。

## 5. 明确未恢复

- OIDC（`OidcController` / `OidcLoginService`）、`RedisRateLimiter`、`ScanTaskReaper`
  以及 `ScanTask` 回收相关旧实现：不在本次复测/仓库扫描范围。
- `FindingService` 旧的分页 `PagedFindings`、`stats()`、按规则/来源/VEX 的旧筛选参数：
  HEAD 当前列表契约不含这些方法，未恢复；仅恢复预览过滤。
- `AppProperties`/扫描器请求中的休眠引擎供给字段（`depreach/zizmor/jelly/jelly_vulns/fingerprint_db`）：
  与本次复测/仓库扫描无直接关系，旧代码中扫描器侧缺省为空，未恢复。
- `ScannerBusinessClient.downloadTo`（模型管理下载）等旧能力：未恢复；该客户端不涉及
  `repo_url/repo_branch` 字段，无需改动。
- 未新增迁移脚本（V16 的 `finding_retest.result/previous_status/finished_at` 与
  `scan_task.dispatch_json`、V18 的 `rule_id` 已存在）。

## 6. 验证

环境：

```powershell
$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'
$env:TEMP=$env:TMP
mvn -B -ntp test
```

结果（2026-12-15）：

- 定向测试（13 个相关测试类）：**66 run / 0 failures / 0 errors / 0 skipped**
- 全量 `mvn -B -ntp test`：**616 run / 0 failures / 0 errors / 4 skipped**
  （基线 581，增加 35 条；BUILD SUCCESS，exit 0）

## 7. 关注点 / 后续验证建议

1. 本次测试均为纯 JUnit 5 + Mockito + AssertJ，不连真实 MySQL/MinIO/扫描器；
   需由部署后的端到端验证确认：
   - `JSON_EXTRACT` 在 `dispatch_json` 上的配额/自动复测/预览过滤；
   - 复测任务派发后 `dispatch_json` 实际落库内容与 scanner 请求字段；
   - CI 调用 `POST /api/scans/repo` 创建仓库扫描并回调后自动登记/收口复测。
2. `FindingService` 保留 5 参构造仅用于既有测试/旧调用；Spring 运行时使用带 `@Autowired`
   的 6 参构造。若后续有别的代码直接 `new FindingService(5 参)` 并调用 `submitRetest`，
   会因缺少 `ScanService` 将派发标记为 FAILED（不会抛 500），这是有意的兼容兜底。
3. 预览过滤依赖 `dispatch_json` 写入非空 JSON；历史任务 `dispatch_json IS NULL` 时
   `COALESCE(..., 'false') <> 'true'` 为真，不会被误排除。
4. 仓库扫描配额按 `dispatch_json.repoUrl` 判定；未恢复旧 `ScanTaskReaper`，
   若扫描器长时间不回调，运行中任务仍会占用配额（与旧实现边界一致，属运维/后续项）。
5. `createRepoTask` 缺少 `projectId` 在 Service 层抛 `IllegalArgumentException`，
   由 `ApiExceptionHandler` 映射为 400（测试已直接验证映射）；Controller 的 `@Valid`
   只约束 `repoUrl` 非空，`projectId` 为业务必填。
