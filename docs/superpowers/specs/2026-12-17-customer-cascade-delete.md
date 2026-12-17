# Spec：客户级联删除（两模式删除契约）—— 2026-12-17

## 背景与问题

`CustomerService.delete`（原 `:200-218`）对名下有软件（project）或管理评估（checklist_assessment）
的客户一律拒绝：`客户下还有 N 个软件，请先迁移或删除`。用户在真实使用中反复撞上这个
「删不掉」：挂接数据本身无法迁移（无迁移入口），一个测试客户用过一次扫描就永远删不掉。

需求确认：删除要能工作，但**默认仍是安全的严格模式**；级联删除作为显式的、破坏性的
第二模式提供（前端二次确认），按真实 FK 图做**有序、单事务**的清除。

## 实证依据（FK 图，逐条对齐迁移文件）

此前一轮 5 轮真实库清理曾实证过删除顺序；本实现将该顺序逐条回溯到迁移文件的 FK 定义：

| 约束 | 定义位置 | 语义 | 对顺序的约束 |
| --- | --- | --- | --- |
| `report.scan_task_id → scan_task` | V1:155 | RESTRICT（无 ON DELETE） | report 必须先于 scan_task 删除 |
| `finding_retest.finding_id / finding_review.finding_id → finding` | V1:133/143 | RESTRICT | 先删 retest/review 再删 finding |
| `finding_retest.scan_task_id → scan_task` | V1:144 | RESTRICT | 同上（retest 先于 scan_task） |
| `finding.asset_id → asset` | V26:36 | ON DELETE SET NULL | finding 先删（asset 删除时 DB 兜底置空） |
| `scan_result.scan_task_id → scan_task` | V1:105 | RESTRICT | 先删 scan_result |
| `sbom_record.scan_task_id / project_id` | V1:166/167 | RESTRICT | 先删 sbom_record |
| `checklist_assessment_scan.scan_task_id → scan_task` | V12:192 | RESTRICT | 先删绑定行 |
| `checklist_*` 子表 → `checklist_assessment` | V12:191/225/250/284, V14:24 | ON DELETE CASCADE | 仍显式删（belt-and-braces，不依赖隐式级联） |
| `report.assessment_id → checklist_assessment` | V12:293 | ON DELETE SET NULL | 单作业删除时报告保留（V12 注释）；级联时报告随客户走 |
| `scan_task.project_id → project` | V1:88 | RESTRICT | scan_task 先于 project |
| `asset.project_id → project` | V1:67 | RESTRICT | asset 先于 project |
| `finding.scan_task_id / project_id → scan_task/project` | V1:120/121 | RESTRICT | finding 先于两者 |
| `project.customer_id → customer` | V20:25 | RESTRICT | project 先于 customer |
| `checklist_assessment.customer_id → customer` | V20:33 | RESTRICT | assessment 先于 customer |
| `sys_user.customer_id → customer` | V28:27 | ON DELETE SET NULL | 不挡删除；实现仍显式 UPDATE 置空以取解绑计数（用户存活） |
| `component_node / component_edge` | V9/V10 | **无 FK**，仅 `tenant_id + project_id/scan_task_id` 列 | 项目数据，随客户清除 |
| `project_risk_score` | V29 | 无 FK（V29 注释：刻意保留历史） | 客户删除语境下快照无归属，随客户清除 |
| `remediation_plan` | V32 | 无 FK（V32 注释：刻意保留处置历史） | 同上 |
| `audit_log` | V1:170 | 无 FK，追加写 | **永不删除**，级联不触碰 |

`report` 没有 `tenant_id` 列（V1 建表 + V21 仅加 `customer_id`），谓词必须走
`customer_id`/`assessment`/`scan_task` 三路子查询；`finding` 也没有租户列，按
project 归属 + scan_task 归属**双路谓词**覆盖（V17 数据修复明确允许
`finding.project_id` 为空但 `scan_task.tenant_id` 挂租户的行）。

## 两模式契约

```
DELETE /api/customers/{id}                 → 严格模式（默认）
DELETE /api/customers/{id}?cascade=true    → 级联模式
```

- **严格模式（默认）**：行为与改造前一致——有软件 → `客户下还有 N 个软件，请先迁移或删除`；
  有管理评估 → `客户下还有 N 份管理评估，请先处理`（可读 400，`IllegalArgumentException`）。
  零引用客户删除成功。返回 `{deleted: true, cascade: false}`。
- **级联模式（`cascade=true`）**：二次确认后调用；单事务按 FK 图逆序清除全部挂接数据。
  报告（report 行）在级联模式下作为客户数据的交付物一并删除（与单作业删除的
  「报告刻意保留」不同：作业删除后客户仍在，报告有归属；客户删除后报告悬挂无意义）。
  返回 `{deleted: true, cascade: true, projects, findings, assessments, reports}`。
- 跨租户 / 不存在的客户：两种模式同一 404（`NotFoundException`），不泄露存在性。

## 级联顺序（单事务，`deleteCascade`）

```
0. SELECT name FROM customer（审计用；行删后查不到）
1. SELECT id FROM checklist_assessment WHERE customer_id = ? AND tenant_id = ?
2. SELECT object_key FROM checklist_evidence WHERE assessment_id IN (...)   ← MinIO 键，先收集
3. DELETE report（customer_id / assessment / scan_task 三路谓词）           ← RESTRICT: report→scan_task
4. DELETE finding_retest、finding_review（经 finding 双路谓词中转）
5. DELETE finding（project 归属 + scan_task 归属双路谓词）
6. DELETE checklist_assessment_scan、checklist_response、checklist_evidence、
      checklist_manual_fact、checklist_assessment_summary（父表子查询谓词）
   DELETE checklist_assessment WHERE customer_id = ? AND tenant_id = ?
7. DELETE sbom_record（scan_task + project 双挂）、scan_result
8. DELETE component_node、component_edge、asset、project_risk_score、remediation_plan
9. DELETE scan_task（tenant_id + project 子查询）
10. DELETE project WHERE tenant_id = ? AND customer_id = ?
11. UPDATE sys_user SET customer_id = NULL WHERE customer_id = ? AND tenant_id = ?  ← 用户存活
12. DELETE customer WHERE id = ? AND tenant_id = ?（0 行 → IllegalStateException 全事务回滚）
```

租户谓词风格与 `ChecklistAssessmentService.deleteAssessment` 一致：子表没有
`tenant_id` 列时走父表子查询（belt-and-braces）；`component_node/edge`、
`project_risk_score`、`remediation_plan` 自带 `tenant_id` 直接过滤。

## MinIO 与审计

- **MinIO（尽力而为）**：DB 删除**前**收集 `checklist_evidence.object_key`
  （前缀 `checklist-evidence/{tenant}/{assessment}/`）；事务内逐个
  `removeObject(bucket=opensca-artifacts)`；单个对象失败只 WARN
  （`客户级联删除证据对象失败（数据库行已删除）`）不回滚——与
  `ChecklistAssessmentService.deleteAssessment` 的证据清理同款模式；
  残留对象可按前缀离线清理。
- **审计（追加写）**：`AuditService.ACTION_CUSTOMER_DELETE_CASCADE = "CUSTOMER_DELETED_CASCADE"`，
  target_type=`customer`，detail = `{cascade, customerId, name, projects, findings,
  assessments, reports, scanTasks, usersUnbound, evidenceObjects}`（计数取自
  DELETE/UPDATE 返回行数，与实际删除量一致）。严格模式沿用 `CUSTOMER_DELETE`。
  `audit_log` 无外键、追加写，级联不触碰——评估历史口径在审计层完整保留。

## sys_user 决策

`sys_user.customer_id` 为 ON DELETE SET NULL（V28），DB 本来就不会挡删除；实现仍显式
UPDATE 置空并取 `usersUnbound` 计数进审计。**用户行存活**——门户账号不随客户消失
（与此前实证清理一致：只解绑、不删用户）。解绑后门户按 fail-closed 403（V28 注释），
不会退化成"看全部"。

## 测试与验证输出

- 新增 `CustomerCascadeDeleteTest`（8 用例，纯 JUnit + Mockito，SQL 形状断言：
  顺序 = FK 逆序、谓词文本、绑定参数、审计计数、MinIO removeObject 键值、
  跨租户 404 零触碰、MinIO 失败不回滚、控制器 `?cascade` 反射接线）。
  说明：任务描述中的 "store-merging fakes" 在本仓库不存在——既有 CustomerService
  测试为 mock 风格，级联顺序断言在假库（无 FK）下反而会失真，故沿用仓库真实的
  `ChecklistAssessmentDeleteTest` SQL 形状约定。
- 既有 `CustomerServiceTest`（3 用例）适配新构造器；严格模式拒绝行为回归不变。
- 前端：`CustomerPages.test.jsx` 新增 2 用例（有挂接数据 → 双按钮 + `?cascade=true`；
  严格按钮失败时对话框保持打开）；零引用用例改用零引用客户（原 fixture 带
  `softwareCount: 2`，会走新双按钮分支）。

验证输出（2026-12-17，本机）：

```
backend:  mvn -B -ntp test  →  Tests run: 1137, Failures: 0, Errors: 0, Skipped: 4  (BUILD SUCCESS)
frontend: npx vitest run    →  Test Files 80 passed (80), Tests 683 passed (683)
frontend: npx eslint <touched files> → 0 problems；npx tsc --noEmit → 0 errors
```

（基线 1129 run / 0 failures / 4 skipped → 1137 run：新增 8 个级联删除用例。）

## 明确不做 / 风险

- 不做软删除/回收站（YAGNI；审计已留删除事实与计数）。
- 不迁移挂接数据（无迁移入口是「删不掉」的根因；级联模式即出口）。
- RUNNING 状态的 scan_task 一并删除（级联语境下任务背后 scanner 执行流产生的
  回调会 404，与 `ScanService.deleteTask` 只删终态不同——级联按客户清算，不做状态门；
  已在 Javadoc 注明）。此为已知取舍：删除进行中客户的扫描会让 scanner 侧执行空转一次。
- docker/数据库不重建：由用户自行执行（本任务明确不动运行环境）。
