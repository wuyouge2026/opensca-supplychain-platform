# P1-3：管理评估生命周期与证据材料

- 日期：2026-12-15
- 范围：仅后端 `spring-api/`；未触碰 `web/`、`opensca_scanner/`；未重建镜像/重启容器。
- 迁移：新增 **V33**（`src/main/resources/db/migration/V33__checklist_manage_permission.sql`）及回滚脚本
  `src/main/resources/db/rollback/V33__checklist_manage_permission.rollback.sql`。
  V33 只补权限点，不改 `checklist_assessment` / `checklist_evidence` 表结构（V12 已有生命周期列与证据表）。

## 1. 问题复核（审计证据）

- `checklist_assessment` 已有 `started_at / submitted_at / reviewed_at / locked_at / locked_by / row_version`
  （V12），但服务层从不写：没有 submit / review / lock / reopen 端点，作业永远停在 `DRAFT`。
- `checklist_evidence` 表已存在，服务层只有报告装配里的 SELECT（`ChecklistAssessmentService`
  的「证据与说明」章节），没有写入路径。
- `ChecklistAssessmentController` 所有写端点原先没有 `@RequirePermission`，任意登录用户都能驱动评估。

## 2. 生命周期状态机（服务层强制）

主路径：`DRAFT → SUBMITTED → REVIEWED → LOCKED`；重开：`REVIEWED / LOCKED → DRAFT`。

| 当前状态 | 允许的下一状态 | 触发端点 | 写入的列 |
|---|---|---|---|
| `DRAFT` | `SUBMITTED` | `POST /api/checklist/assessments/{id}/submit` | `status`、`submitted_at=now`、`started_at=COALESCE(started_at, now)`、`updated_at`、`row_version+1` |
| `SUBMITTED` | `REVIEWED` | `POST .../{id}/review` | `status`、`reviewed_at=now`、`signer_json.review`、`updated_at`、`row_version+1` |
| `REVIEWED` | `LOCKED`、`DRAFT` | `POST .../{id}/lock`；`POST .../{id}/reopen` | 锁定时 `locked_at=now`、`locked_by=当前用户`；重开见下 |
| `LOCKED` | `DRAFT` | `POST .../{id}/reopen` | `status=DRAFT`，清空 `submitted_at / reviewed_at / locked_at / locked_by`，`updated_at`、`row_version+1` |
| 其它组合 | — | — | `StateConflictException` → HTTP 409（可读：当前状态 / 目标状态 / 允许值） |

决策说明：

- **锁只能从 `REVIEWED` 进入**（不能跳过复核直接从 `SUBMITTED` 锁定）。
- **重开只允许从 `REVIEWED` / `LOCKED` 回到 `DRAFT`**；`DRAFT` 与 `SUBMITTED` 重开返回 409。
- **`SUBMITTED` 起冻结编辑**：与 `REVIEWED` / `LOCKED` 一样，所有写路径拒绝；需要修改先重开为 `DRAFT`。
- 复核说明可选，存进现有 `signer_json` 的 `review` 键（不新增列）：
  `{"review":{"note":"...","reviewedBy":"...","reviewedAt":"..."}}`，保留该列里既有的签署栏参数。
- 重开原因可选（`{ "reason": "..." }`，≤1000 字符），只记审计，不落业务列。
- **乐观并发**：`row_version` 原先只在建行时默认 0、从未更新。本次在四个状态迁移上
  `row_version = row_version + 1`，SQL 条件带 `LOWER(status) = ? AND row_version = ?`；
  更新 0 行返回可读 409「状态已变更，请刷新后重试」。`GET /{id}` 响应补 `rowVersion`。
- **租户隔离**：所有读写先 `requireAssessment(tenantId, id)`；跨租户与不存在统一 404「作业不存在」。
- **审计**（目标类型 `checklist_assessment`，目标 id 为作业 id，主体为当前登录用户）：
  `CHECKLIST_ASSESSMENT_SUBMITTED` / `CHECKLIST_ASSESSMENT_REVIEWED` /
  `CHECKLIST_ASSESSMENT_LOCKED` / `CHECKLIST_ASSESSMENT_REOPENED`；detail 含
  `assessmentId/projectId/scope/fromStatus/toStatus/rowVersion`，复核含 `note`，锁定含 `lockedBy`，重开含 `reason`。
  动作名常量集中在 `AuditService`。
- **谁能重开 / 锁定 / 复核**：与其它管理评估写操作一致，要求 `checklist:manage`（V33 授予 ADMIN 与 USER）；
  不另做服务层 ADMIN 判断，避免与动作权限模型形成两套口径。动作与操作人全部进审计。

## 3. 不可变守卫（服务层，不只在控制器）

`ChecklistAssessmentService.requireEditable(AssessmentRow)` 在以下每个写方法开头调用；
非 `DRAFT`（含 `SUBMITTED / REVIEWED / LOCKED`）抛 `StateConflictException`（409），
文案形如「检查表作业状态为 LOCKED，不可修改（仅 DRAFT 可编辑；如需修改请先重开为 DRAFT）」：

| 写路径 | 方法 | 守卫位置 |
|---|---|---|
| 单条填写 `PUT /{id}/responses/{itemNo}` | `saveResponse` | 取到作业后、解析条款前 |
| 批量填写 `POST /{id}/responses:batch` | `saveResponses` | 进入逐条循环前（避免「部分成功」把 409 吞成 failed 列表） |
| 自动回填 `POST /{id}/autofill` | `autofill` | 调事实装配 / 引擎前 |
| 合成重算 `POST /{id}/summary:recompute` | `recomputeSummary` | 调引擎前 |
| 绑定扫描 `POST /{id}/scans` | `bindScan` | 校验扫描任务前 |
| 生成报告 `POST /{id}/report` | `generateReport` | 装配引擎负载前 |
| 保存报告章节 `PUT /{id}/report-blocks` | `putReportBlocks` | 写库前 |
| 人工事实 `PUT /{id}/manual-facts` | `putManualFacts` | 校验/写库前 |
| 证据上传 `POST /{id}/evidence` | `uploadEvidence` | 校验条款/落库/写 MinIO 前 |
| 证据删除 `DELETE /{id}/evidence/{evidenceId}` | `deleteEvidence` | 删库/删对象前 |

只读端点（详情、响应列表、快照、材料缺口、报告章节读、报告下载、证据列表/下载）不设冻结守卫。

## 4. 证据材料契约

| 方法 & 路径 | 权限 | 说明 |
|---|---|---|
| `POST /api/checklist/assessments/{id}/evidence` | `checklist:manage` | `multipart/form-data`：`file` 必填；`itemId`、`note`、`evidenceType` 可选 |
| `GET /api/checklist/assessments/{id}/evidence` | 登录 + 租户 | 仅元数据，不返回对象字节；按 id 升序 |
| `GET /api/checklist/assessments/{id}/evidence/{evidenceId}/download` | 登录 + 租户 | 从 MinIO 流式返回，`Content-Disposition: attachment` + 原始文件名 |
| `DELETE /api/checklist/assessments/{id}/evidence/{evidenceId}` | `checklist:manage` | 仅 DRAFT 可删；删 DB 行 + 尽力删 MinIO 对象 + 审计 |

上传校验与落库：

- 文件非空（`file == null / isEmpty / size <= 0`）→ 400「上传文件不能为空」；
- 大小上限 **20MB（20,971,520 字节）** → 400「证据文件过大：上限 20MB（… 字节），当前 … 字节」
  （Spring multipart 全局上限更大，20MB 是检查表证据自身的业务上限）；
- 作业必须属于当前租户 → 否则 404；作业必须为 `DRAFT` → 否则 409；
- `itemId` 若提供，必须属于该作业的模板版本（`checklist_item.id = ? AND version_id = ?`）→ 否则 404；
- `evidenceType` 缺省 `FILE`（表列缺省 `TEXT` 保留给纯文本证据），规范化为大写、上限 16 字符；
- `note` 可选、trim、上限 10000 字符；
- 文件名去除路径与控制字符、上限 255；对象键
  `checklist-evidence/{tenantId}/{assessmentId}/{uuid}.{ext}`（扩展名只保留字母数字）；
- 内容 SHA-256 小写十六进制写入 `checksum`；`size_bytes=实际字节数`；`uploaded_by=当前登录用户`；
  `object_key/file_name/content_type/evidence_type/note` 同批落库；
- 先插 `checklist_evidence` 行再写 MinIO（写对象失败时事务回滚，不留下无对象行）；
  成功记审计 `CHECKLIST_EVIDENCE_ADD`（detail 含 evidenceId/itemId/evidenceType/fileName/sizeBytes/checksum/objectKey）；
- 删除成功后记审计 `CHECKLIST_EVIDENCE_DELETE`（detail 含 evidenceId/fileName/objectKey）；MinIO 删除失败只告警，不把已删除行变成 500；
- 下载/删除均先校验作业租户，再按 `id + assessment_id` 取证据行；跨租户 / 跨作业统一 404「证据不存在」；
- 列表与上传响应字段：`evidenceId, assessmentId, itemId, evidenceType, objectKey, fileName, contentType, sizeBytes, checksum, note, uploadedBy`；
  列表行另有 `refType/refId/createdAt`；
- 既有 `ChecklistReportTab` 的「证据与说明」装配仍读 `checklist_evidence`（`evidence_type / file_name / note / uploaded_by / created_at`），上传行的 `file_name` 非空，会自然出现在报告证据清单中。

## 5. 权限决定

- 新增权限点 **`checklist:manage`**（名称「管理评估维护」，模块 `checklist`）；
- V33 按 V30/V32 的 **`INSERT IGNORE INTO permission` + 按 `code` 精确取行的 `SELECT` 授权**口径，
  授予 `ADMIN` 与 `USER`，幂等可重跑；
- 失败闭环（fail-closed）理由：`AuthInterceptor` 通过 `PermissionGuard.allows` 判权，
  **拿不到授权集合就拒绝**；权限码不在 `permission` 表里等于要求一个不存在的权限，除 ADMIN 外全员 403。
  因此必须同时把权限码写进 `permission` 并授予内置角色，授权页才能列举/启停它；
- `ChecklistAssessmentController` 的全部写端点（原有 9 个 + 新增提交/复核/锁定/重开/证据上传/证据删除 6 个，共 15 个）
  统一挂 `@RequirePermission("checklist:manage")`；读端点仍只要求登录 + 租户过滤；
- 为什么授给 USER：此前这些写端点对 USER 本就开放，本次补权限约束而不收紧既有角色边界；
  只读角色（如 CUSTOMER）不在授权集合内，写操作会被拒绝；
- `PermissionAnnotationCoverageTest` 已把 `ChecklistAssessmentController` 纳入清单
  （`KNOWN_CODES` 补 `checklist:manage`，写端点基线 29 → 44）；
- 回滚脚本先删 `role_permission` 再删 `permission`，并提示先回退代码，避免非 ADMIN 全量 403。

## 6. 测试与验证

新增/更新测试（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文；MinIO 用 mock）：

- `ChecklistAssessmentLifecycleTest`（27 例）：
  - 四个合法迁移（submit/review/lock/reopen；验证 SQL 写对应时间戳、`locked_by`、`row_version+1`、
    `WHERE ... LOWER(status) = ? AND row_version = ?`，review 说明进 `signer_json.review` 且保留既有签署栏）；
  - 非法跃迁（重复提交、DRAFT 越级复核、SUBMITTED 直接锁定、DRAFT/SUBMITTED 重开）→ 409 且不写库不审计；
  - 跨租户作业 → 404；`row_version` 更新 0 行 → 409「状态已变更，请刷新后重试」；
  - LOCKED 拒绝 saveResponse / batch / autofill / recompute / bindScan / generateReport / report-blocks /
    manual-facts / 证据上传与删除，且不触碰引擎、不写库、不审计；SUBMITTED 同样冻结；
  - 证据：上传 happy path（checksum、objectKey 前缀、uploaded_by、审计、PreparedStatement 字段）、
    itemId 校验、空文件 400、超 20MB 400、跨租户 404；列表/下载/删除租户与跨作业隔离；
    删除校验 MinIO 删除与审计。
- `ChecklistManagePermissionMigrationTest`（4 例）：V33 权限点/授权口径/说明 fail-closed/回滚顺序。
- `PermissionAnnotationCoverageTest`：纳入 `ChecklistAssessmentController`（写端点基线 44）。

执行结果（2026-12-15，JDK 21）：

```text
mvn -B -ntp -Dtest=ChecklistAssessmentLifecycleTest,ChecklistManagePermissionMigrationTest,PermissionAnnotationCoverageTest test
Tests run: 37, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS

mvn -B -ntp test
Tests run: 847, Failures: 0, Errors: 0, Skipped: 4
BUILD SUCCESS
```

基线为 816 run / 0 failures / 4 skipped；新增 31 个测试（生命周期/证据 27 + 迁移 4，权限覆盖测试为既有用例扩展）后为 847 run / 0 failures / 4 skipped。

## 7. 范围说明与后续

- 未新增 `IN_PROGRESS` / `ARCHIVED` 状态：当前 4 份作业全为 `DRAFT`，采用 `DRAFT → SUBMITTED → REVIEWED → LOCKED`
  与重开回 `DRAFT` 的最简闭环；后续如需 `IN_PROGRESS` 可在 `ALLOWED_TRANSITIONS` 与迁移注释中扩展。
- 本切片不实现冲突豁免、报告签署栏编辑与 `ADMIN_ACTIONS` 逐动作管理员表（`/lock` 等已由 `checklist:manage` 控制）；
- 证据对象按 `checklist-evidence/{tenant}/{assessment}/` 归档，但尚未纳入证据中心 ZIP 导出；
- 未做真实容器/数据库验证（按任务要求不重启容器、不重建镜像）；V33 与接口需在下次部署时随迁移执行。
