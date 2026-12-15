# P1-2：整改计划实体与合规率口径修正

- 日期：2026-12-15
- 范围：仅后端 `spring-api/`；未触碰 `web/`、`opensca_scanner/`；未重建镜像/重启容器。
- 迁移：新增 **V32**（`src/main/resources/db/migration/V32__remediation_plan.sql`）及回滚脚本
  `src/main/resources/db/rollback/V32__remediation_plan.rollback.sql`。

## 1. 问题 A：仪表板 `compliance_rate` 把 CONFIRMED 算成合规

### 修复前（证据，`EnterpriseController#dashboard`）

```sql
-- Compliance rate — approximate: findings with status=FIXED or CONFIRMED as "compliant"
SELECT COUNT(*) FROM finding
WHERE status IN ('FIXED','CONFIRMED','FALSE_POSITIVE','WONT_FIX')
  AND <tenant/customer project filter>
```

`CONFIRMED` 表示“已确认漏洞”，仍是开放风险。把它算进已关闭/合规会让 KPI 虚高
（审计口径：“把已确认漏洞算成合规”）；同时未使用 `LOWER(status)`，库中历史混合大小写行会被漏算。

### 修复后（`EnterpriseController#dashboard`）

已关闭集合直接由 `FindingService.RESOLVED_STATUSES` 派生（单一事实来源，已将其公开）并转小写后拼入 SQL，
避免两处口径漂移：

```sql
-- compliance_rate = 已关闭发现 / 全部发现
SELECT COUNT(*) FROM finding
WHERE LOWER(status) IN ('false_positive','fixed','wont_fix')
  AND <tenant/customer project filter>

-- fix_rate = FIXED / 全部发现
SELECT COUNT(*) FROM finding
WHERE LOWER(status) = 'fixed'
  AND <tenant/customer project filter>
```

- `compliance_rate` 保持原响应键不变，语义改为 **已关闭发现 / 全部发现**；
- 新增 `kpi.fix_rate` = **FIXED / 全部发现**（不改变既有响应字段）；
- 已关闭集合恰好是 `FIXED`、`FALSE_POSITIVE`、`WONT_FIX`，大小写不敏感；`CONFIRMED` 不再计入；
- 过滤参数仍按位复用客户/租户 `CustomerScope.projectFilter`，不放松范围。

### 其他站点（对 `spring-api/` 全量 grep 的结果）

| 站点 | 发现 | 处理 |
|---|---|---|
| `EnterpriseController#dashboard` | 唯一把 `CONFIRMED` 写进 `status IN (...)` 已关闭口径的 SQL | 已修正 |
| `CopilotTools#reviewStatus` | 只把 `OPEN` 计为 `pendingReview`；仅有 `CONFIRMED` 时 `pendingReview=0`，提示语却输出“该项目的风险都已处置完毕”，语义上把 `CONFIRMED` 当成已处置 | 已修正：新增 `unresolved`（不属 `FindingService.RESOLVED_STATUSES` 的条数），提示语区分“未复核 / 未关闭（已确认等）/ 已关闭” |
| `PortalService` | 使用 `fixed/false_positive/wont_fix/closed/accepted/resolved`，不含 `CONFIRMED` | 无需修改（口径更宽但未把确认漏洞当已关闭） |
| `FindingService#findingSummary` / `ProjectRiskScoreService` | 已使用 `FIXED/FALSE_POSITIVE/WONT_FIX` 已解决集合 | 无需修改 |
| `CopilotActionRegistry` | `CONFIRMED` 是复核动作的合法目标状态/复测资格状态，不是合规统计 | 无需修改 |

## 2. 问题 B：整改与防护没有业务实体

此前只有 `remediation_draft`（AI 草稿，按 `user_id` 归属的文本），没有责任人、期限、措施与验证闭环；
“整改了多少 / 谁负责 / 何时完成”无法从业务表回答。V32 新增 `remediation_plan`
（与草稿域物理隔离，草稿不参与本表统计与状态机）。

### 表结构（`remediation_plan`）

| 字段 | 类型 | 约束/默认 | 说明 |
|---|---|---|---|
| `id` | BIGINT | PK AUTO_INCREMENT | |
| `tenant_id` | BIGINT | NOT NULL | 租户归属，直接落在行上；查询一律带 `tenant_id = ?` |
| `project_id` | BIGINT | NOT NULL | 项目归属；创建时校验属于当前租户 |
| `finding_id` | BIGINT | NULL | 可选；若填必须属于同项目/同租户 |
| `asset_id` | BIGINT | NULL | 可选；若填必须属于同项目/同租户 |
| `title` | VARCHAR(500) | NOT NULL | 标题 |
| `strategy` | VARCHAR(16) | NOT NULL | `MITIGATE` / `ACCEPT` / `TRANSFER` / `AVOID` |
| `owner` | VARCHAR(120) | NULL | 负责人 |
| `due_date` | DATE | NULL | 计划完成日 |
| `status` | VARCHAR(16) | NOT NULL DEFAULT `'OPEN'` | `OPEN` / `IN_PROGRESS` / `DONE` / `VERIFIED` / `CLOSED` |
| `measures` | TEXT | NULL | 防护/整改措施 |
| `verification_note` | TEXT | NULL | 验证说明；进入 DONE/VERIFIED 前必须非空 |
| `created_by` | VARCHAR(120) | NOT NULL DEFAULT `''` | 创建人（当前登录用户） |
| `verified_by` | VARCHAR(120) | NULL | 验证人（进入 VERIFIED 时写入） |
| `verified_at` | TIMESTAMP | NULL | 验证时间（进入 VERIFIED 时写入） |
| `created_at` | TIMESTAMP | NOT NULL DEFAULT CURRENT_TIMESTAMP | |
| `updated_at` | TIMESTAMP | NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP | |

索引：`idx_remediation_plan_project (tenant_id, project_id)`、
`idx_remediation_plan_status (tenant_id, status)`、`idx_remediation_plan_finding (finding_id)`。

**外键决定**：不建 `finding` / `project` / `asset` 外键。沿用 V29（风险评分快照）与 V31（孤儿资产）的
既定风格：处置计划是历史与审计证据，finding/项目被删除后仍要保留“当时怎么处置、谁验证关闭”的记录；
归属正确性由服务层在创建/更新时按 `tenant_id + project_id + finding_id` 校验（跨租户按不存在 404），
查询用行上的 `tenant_id` 收窄。

**DELETE 决定**：不提供 `DELETE /api/remediation-plans/{id}`。整改计划是审计证据，软关闭通过状态推进到
`CLOSED` 完成；已 `CLOSED` 的计划拒绝编辑（保留关闭证据）。没有任何物理删除入口。

**权限决定**：`remediation:draft` 只覆盖 AI 草稿，不覆盖业务整改；V32 按 V30 的
`INSERT IGNORE` + 按 `code` 取行授权口径新增 `remediation:manage`，并授予 `ADMIN` 与 `USER`
（与 V23 两内置角色拥有全部业务动作的现状一致）。写端点统一挂 `@RequirePermission("remediation:manage")`，
避免 PermissionGuard fail-closed 因未知权限码拒绝所有用户。读端点要求登录 + 租户过滤，不挂动作权限。
`PermissionAnnotationCoverageTest` 已把新控制器纳入清单（写端点基线 26 → 29）。

### 状态机（服务层强制）

| 当前状态 | 允许的下一状态 |
|---|---|
| `OPEN` | `IN_PROGRESS` |
| `IN_PROGRESS` | `DONE` |
| `DONE` | `IN_PROGRESS`（验证不通过打回）、`VERIFIED` |
| `VERIFIED` | `CLOSED` |
| `CLOSED` | 无（终态） |

- 主路径：`OPEN → IN_PROGRESS → DONE → VERIFIED → CLOSED`。
- 进入 `DONE` 或 `VERIFIED` 时需要非空 `verificationNote`（随请求提交或计划上已有）；
- 进入 `VERIFIED` 时服务层写入 `verifiedBy = 当前登录用户`、`verifiedAt = now()`；
- 非法跃迁 → `StateConflictException`（HTTP 409，可读文案列出当前状态/目标状态/允许值）；
- 非法枚举（strategy/status 不在允许集合）→ `IllegalArgumentException`（HTTP 400）；
- 新建初始状态固定为 `OPEN`；请求体传非 `OPEN` 状态 → 400；
- 写 SQL 带乐观条件 `WHERE id = ? AND tenant_id = ? AND LOWER(status) = ?`，并发改判返回 409。

### 审计（每个写操作）

目标类型 `remediation_plan`，目标 id 为计划 id，主体为当前登录用户（`TenantScope.currentUsername()`）：

- `REMEDIATION_PLAN_CREATED`：detail 含 planId/projectId/findingId/assetId/title/strategy/owner/dueDate/status；
- `REMEDIATION_PLAN_UPDATED`：detail 含 planId/projectId/title/strategy/owner/dueDate/status；
- `REMEDIATION_PLAN_STATUS_CHANGED`：detail 含 planId/projectId/fromStatus/toStatus/verificationNote。

动作名常量集中在 `AuditService`。

## 3. API 契约（给前端）

所有端点要求登录；租户由会话用户推导，请求体不接收 `tenantId`。

### `GET /api/remediation-plans?projectId=&status=&overdue=true`

- `projectId` 可选；`status` 可选（大小写不敏感，非法值 400）；`overdue=true` 可选（只看逾期）。
- 返回 JSON（响应体直接是对象）：

```json
{
  "items": [
    {
      "id": 501,
      "projectId": 101,
      "findingId": 301,
      "assetId": null,
      "title": "升级 lodash",
      "strategy": "MITIGATE",
      "owner": "张三",
      "dueDate": "2026-12-31",
      "status": "OPEN",
      "measures": "升级到 4.17.21",
      "verificationNote": null,
      "createdBy": "alice",
      "verifiedBy": null,
      "verifiedAt": null,
      "overdue": false,
      "createdAt": "2026-12-15T10:00:00Z",
      "updatedAt": "2026-12-15T10:00:00Z"
    }
  ],
  "total": 12,
  "byStatus": {
    "OPEN": 2,
    "IN_PROGRESS": 3,
    "DONE": 1,
    "VERIFIED": 1,
    "CLOSED": 5
  },
  "overdue": 1,
  "matched": 1
}
```

- `total` / `byStatus` / `overdue`：当前租户（可选 `projectId`）范围内的全量口径，**不受** `status` / `overdue` 过滤影响；
- `items`：应用 `status` / `overdue` 过滤后的列表（`overdue` 是行级逾期标记）；
- `matched`：`items` 条数；
- 逾期口径：`due_date IS NOT NULL AND due_date < CURDATE() AND LOWER(status) NOT IN ('done','verified','closed')`；
- `byStatus` 始终包含 5 个状态键（无数据为 0），历史未知状态归入额外 `UNKNOWN` 键。

### `POST /api/remediation-plans`

权限：`remediation:manage`。请求体：

```json
{
  "projectId": 101,
  "findingId": 301,
  "assetId": null,
  "title": "升级 lodash",
  "strategy": "MITIGATE",
  "owner": "张三",
  "dueDate": "2026-12-31",
  "measures": "升级到 4.17.21",
  "status": "OPEN"
}
```

- `projectId` 必填且必须属于当前租户（否则 404）；`findingId`/`assetId` 可选，若填必须属于同项目/同租户（否则 404）；
- `title` 必填（≤500）；`strategy` 必填；`owner` 可选（≤120）；`dueDate` 可为 `yyyy-MM-dd`；
  `status` 可省略或只能为 `OPEN`；成功返回 `RemediationPlanDto`。

### `PUT /api/remediation-plans/{id}`

权限：`remediation:manage`。请求体（只改内容，不改归属/状态）：

```json
{
  "title": "升级 lodash 到 4.17.21",
  "strategy": "MITIGATE",
  "owner": "李四",
  "dueDate": "2027-01-15",
  "measures": "升级并回归测试"
}
```

- `WHERE id = ? AND tenant_id = ?`；跨租户/不存在 → 404；已 `CLOSED` → 409；成功返回最新 DTO。

### `POST /api/remediation-plans/{id}/status`

权限：`remediation:manage`。请求体：

```json
{ "status": "DONE", "verificationNote": "升级完成并通过复测" }
```

- 合法跃迁见第 2 节状态机；`verificationNote` 在进入 `DONE`/`VERIFIED` 时必须非空；
- 非法跃迁 → 409；非法状态值/缺少验证说明 → 400；跨租户/不存在 → 404；成功返回最新 DTO。

### 错误语义汇总

- 400：字段/枚举非法、非 OPEN 初始状态、DONE/VERIFIED 缺少验证说明、项目 ID 缺失；
- 404：计划不存在或跨租户、项目/finding/asset 不属于当前租户或不同项目；
- 409：非法状态跃迁、并发状态变更、编辑已关闭计划；
- 403：未登录/无 `remediation:manage` 权限。

## 4. 测试与验证

新增/更新测试（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文）：

- `EnterpriseDashboardMetricTest`：断言合规率 SQL 使用 `LOWER(status) IN ('false_positive','fixed','wont_fix')`、
  参数仍为租户+客户、SQL 不含 `CONFIRMED`；`compliance_rate`/`fix_rate` 数值；
- `RemediationPlanServiceTest`：创建枚举/状态校验、跨租户项目/finding 404、非法枚举/非法跃迁经
  统一异常处理映射为 400/409、落库字段与审计行、
  更新租户作用域与跨租户 404、状态机合法路径/非法跃迁/缺验证说明/VERIFIED 记录验证人、
  列表计数与逾期 SQL 语义、非法状态过滤；
- `RemediationPlanMigrationTest`：V32 表字段/默认值/索引/无外键/权限点/回滚顺序与备份提示；
- `CopilotToolsTest`：`CONFIRMED` 不再被提示为“都已处置完毕”；
- `PermissionAnnotationCoverageTest`：将 `RemediationPlanController` 三个写端点纳入覆盖（写端点基线 29）。

执行结果（2026-12-15，环境 JDK 21）：

```text
mvn -B -ntp -Dtest=EnterpriseDashboardMetricTest,RemediationPlanServiceTest,RemediationPlanMigrationTest,CopilotToolsTest test
Tests run: 77, Failures: 0, Errors: 0, Skipped: 0

mvn -B -ntp test
Tests run: 816, Failures: 0, Errors: 0, Skipped: 4
BUILD SUCCESS
```

基线为 791 run / 0 failures / 4 skipped；新增 25 个测试后为 816 run / 0 failures / 4 skipped。

## 5. 范围说明与后续

- 本次只新增整改计划实体/API/计数并修正仪表板与 Copilot 提示口径；
  检查表报告中的「风险登记/处置计划/优先级」占位章节**尚未**改为从 `remediation_plan` 自动装配，
  需要独立的报告装配需求再接入（不在 P1-2 的 API 契约内）。
- `remediation_draft` 与 `remediation_plan` 保持物理隔离：草稿的审核/采纳不会自动生成整改计划，
  避免把“认可 AI 文本”误记为业务事实；后续若需要可由人工在整改计划接口中引用草稿内容创建。
