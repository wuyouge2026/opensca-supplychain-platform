# 评估作业删除（DELETE /api/checklist/assessments/{id}）实现记录

- 日期：2026-12-17
- 范围：`spring-api/`（控制器/服务/审计/测试）、`web/`（客户端/作业中心/作业详情/测试）、本文档
- 不动：`opensca_scanner/`、Docker/部署（重建由人工执行）

## 1. 背景与问题

用户报告创建的评估作业无法删除——核实确认：后端**不存在** `DELETE /checklist/assessments/{id}`
端点，前端没有删除按钮，客户端也没有对应函数。作业只能建不能删，错误录入的作业永远留在列表里。

## 2. 状态门（State Gate）：为什么只有 DRAFT 可删

生命周期（V33）：`DRAFT → SUBMITTED → REVIEWED → LOCKED`；REVIEWED/LOCKED 可重开回 DRAFT；
除 DRAFT 外所有写路径由 `requireEditable` 拒绝（可读 409）。

删除遵循同一纪律，但**不复用** `requireEditable`（它的文案是"不可修改"；删除需要自己的解释）：

- **仅 `DRAFT` 可物理删除**；
- `SUBMITTED/REVIEWED/LOCKED` → `StateConflictException`（HTTP 409）：
  「检查表作业状态为 {status}，不可删除（已提交/已评审/已锁定的作业不可删除；请先重开为 DRAFT）」。

**理由（审计链完整性）**：提交/复核/锁定后的作业已经进入审计口径——评估结论、复核人、
锁定人都记录在案；静默物理删除等于抹掉一段评估历史。要改，先重开为 DRAFT（重开动作本身
有审计），删除的始终是"还没进入流转的草稿"。与既有写路径一样，控制器不能绕过状态门：
门在服务层方法内部强制（`normalizeExistingStatus` 之后、任何 DELETE 语句之前）。

## 3. 级联删除映射（Cascade Map）

单事务（`@Transactional deleteAssessment`），先收集证据对象键（DB 删行后就查不到了），
再按子表外键依赖的反向顺序逐张显式删除，最后删头表：

| 顺序 | 表 | 删除谓词 | 返回值用途 |
|---|---|---|---|
| 0 | （SELECT）`checklist_evidence.object_key` | `assessment_id = ?` | MinIO 清理清单 |
| 1 | `checklist_assessment_scan`（V12，3 行实测） | 见下 | 审计 `scansCount` |
| 2 | `checklist_response`（V12，121 行实测） | 见下 | 审计/响应 `responsesCount` |
| 3 | `checklist_evidence`（V12，1 行实测） | 见下 | 审计/响应 `evidenceCount` |
| 4 | `checklist_manual_fact`（V14，2 行实测） | 见下 | — |
| 5 | `checklist_assessment_summary`（V12，2 行实测） | 见下 | — |
| 6 | `checklist_assessment` | `WHERE id = ? AND tenant_id = ?` | 0 行 → 可读 409（并发删除防御） |

**租户谓词（belt-and-braces）**：五张子表都**没有** `tenant_id` 列（查证 V12/V14 DDL），
规范里"子表 DELETE 全部带 tenant_id 谓词"按字面做会引用不存在的列。实现为父表子查询：

```sql
DELETE FROM {child}
 WHERE assessment_id IN (SELECT id FROM checklist_assessment WHERE id = ? AND tenant_id = ?)
```

头表查找本身已按租户 404（`requireAssessment`），子查询是兜底一层，不依赖 FK 报错暴露问题。
显式 DELETE 而不是只靠 FK `ON DELETE CASCADE`：级联行为对读代码的人不可见、审计拿不到行数、
且规范要求显式化；FK 级联仍在，作为最后防线。

**copilot_action_proposal（规范第 2 点，已核实后跳过）**：查证 V24 DDL——该表只有
`tenant_id/user_id/conversation_id/action_id/args_json/preview_json/...`，**没有 assessment_id
列**（args 是动作快照，不按 assessment 关联）。无需级联，无需 pre-check，规范允许"没有就跳过并注明"。

## 4. MinIO 证据清理（尽力而为，best-effort）

- 对象键在 DB 删除前收集（`SELECT object_key FROM checklist_evidence WHERE assessment_id = ?`）；
- DB 六条 DELETE 完成后，对每个非空 object_key 走 `minioClient.removeObject`（与既有
  `deleteEvidence` 同款模式；键空间 `checklist-evidence/{tenantId}/{assessmentId}/…`，P1-3 上传约定）；
- **失败只 WARN 不回滚**（`log.warn("删除作业证据对象失败（数据库行已删除）…")`）：库行已删，
  把请求变成 500 只会让调用方重试一个已不存在的作业；残留对象可按前缀离线清理。文档化于
  服务方法 javadoc 与本节。

## 5. 报告保留决策（Reports Kept）

**`report` 行与其 MinIO 对象一律不动。**

- 理由：报告是**独立交付物**——客户可能还需要它；作业删除后报告仍在报告中心（报告中心按
  `report` 表自身读取），下载路径不依赖作业存在。
- 数据库层已支持：V12 给 `report.assessment_id` 建 FK 时特意写成
  **`ON DELETE SET NULL`**（V12 注释原话："删作业不应被报告行卡住，报告留档本身仍有价值"）。
  删除作业时 `assessment_id` 由数据库自动置 NULL，无孤儿行、无 FK 报错。
- 测试锁定：`delete_DRAFT_报告行不动_报告中心仍可下载` 断言全程无任何 `report` 写语句。
- javadoc / 控制器注释 / 前端对话框文案 / 成功提示均已写明"已生成的报告保留在报告中心"。

## 6. 审计

`AuditService.ACTION_CHECKLIST_ASSESSMENT_DELETED = "CHECKLIST_ASSESSMENT_DELETED"`，
actor=当前用户，target=`checklist_assessment/{id}`，detail：

```json
{"assessmentId", "name", "scope", "status", "evidenceCount", "responsesCount",
 "scansCount", "evidenceObjectsCleanup"}
```

`evidenceCount/responsesCount` 来自各 DELETE 语句的返回行数（不额外发 COUNT 查询，
事务内读数与实际删除一致）；`scansCount/evidenceObjectsCleanup` 为规范字段之外的补充上下文。

## 7. 权限与路由

- 端点：`DELETE /api/checklist/assessments/{id}`，与其它全部作业写端点完全同款：
  `@RequirePermission("checklist:manage")`（V33 授予 ADMIN/USER）；本前缀登录由
  AuthInterceptor 统一要求。**没有**额外 AdminGuard——与其他写接口的 guard 保持逐字一致。
- 仓库的 `PermissionAnnotationCoverageTest`（写端点清单守卫）同步更新：
  `WRITE_ENDPOINT_COUNT 46 → 47`，登记 `ChecklistAssessmentController#delete = checklist:manage`。
  （第一次全量跑挂在这两个基线用例上——这正是该守卫的用途：新写端点必须显式入册。）

## 8. 前端

- `client.js`：`deleteChecklistAssessment(id)` → `DELETE /checklist/assessments/{id}`；
  `request` 包装器保留 `err.response.data.message` 与 `err.status`（409 直接可用）。
- **作业中心（AssessmentCenter）**：
  - 每行操作列新增「删除」按钮，**fail-closed**：无 `checklist:manage` 不渲染（`usePermissions().has`）；
  - 仅 `status === 'DRAFT'` 行可点；非 DRAFT 行 disabled + Tooltip
    「已提交/已评审/已锁定的作业不可删除；请先重开为 DRAFT」；
    （Tooltip 用 `describeChild`：默认模式会把 tooltip 文本写成按钮 aria-label，
    顶掉可访问名称「删除」，screen reader 与测试都无法按名字找到按钮。）
  - MUI 确认对话框：展示作业名/ID、级联范围与"报告保留"边界，**必须输入作业名**（逐字匹配）
    才解锁「确认删除」；每次打开重置输入；409 等可读错误显示在对话框内且列表不刷新；
  - 成功后：绿色提示（含清理统计与"报告保留"说明）+ 刷新列表。
- **作业详情（AssessmentDetail）**：头部操作区新增「删除作业」，同一状态门/权限门/输入作业名
  确认；成功后导航回列表并经 `location.state` 抬升成功提示。

## 9. 测试与门禁输出

### 后端（新增 `ChecklistAssessmentDeleteTest`，纯 JUnit 5 + Mockito，不启 Spring）
9 个用例：DRAFT 级联六语句顺序+双参数+审计 detail 全字段；SUBMITTED/REVIEWED/LOCKED 409
不删库不删对象不审计；跨租户 404；报告行零写语句；MinIO 故障只告警不阻断；无证据不调 MinIO；
计数来自 DELETE 返回值；控制器注解反射断言（路径+权限）。

- `mvn -B -ntp test`：**Tests run: 1129, Failures: 0, Errors: 0, Skipped: 4 → BUILD SUCCESS**
  （基线 1120 run + 9 新增；基线口径 0 failures / 4 skipped 不变）。
  过程中一次全量失败为 `PermissionAnnotationCoverageTest` 的端点清单守卫（见 §7），按守卫
  设计意图登记后复跑转绿——未放宽任何断言语义。

### 前端（`ChecklistPages.test.jsx` 新增 4 个删除用例，先 RED 后 GREEN）
DRAFT 行确认流（按钮→禁用→输入作业名→解锁→调用+刷新）；非 DRAFT disabled+Tooltip 文案；
无权限不渲染；409 可读信息展示且列表不刷新。

- `npx tsc --noEmit`：exit 0
- `npx eslint src`：exit 0（仅既有 warnings，无新增规则命中）
- `npx vitest run`：**Test Files 80 passed (80) / Tests 681 passed (681)**
  （基线 677 + 4 新增）
- `npx vite build`：**exit 0，✓ built in 28.34s**（12706 modules transformed）。
  备注：默认 %TEMP% 下 esbuild 偶发「remove ...esbuild-xxx: Access is denied」（esbuild 服务
  进程清理临时文件的 Windows 环境问题，transform 已全部完成）；`TMP/TEMP` 指到项目本地目录
  后稳定复现 exit 0，与代码无关。

## 10. 遗留说明

- 状态门拒绝已提交/评审/锁定作业的删除是**有意设计**（§2），前端 disabled + Tooltip 已把
  出路（先重开为 DRAFT）讲清楚。
- MinIO 残留对象（删除失败场景）目前无后台清扫任务；键前缀 `checklist-evidence/{tenant}/{assessment}/`
  可支撑离线脚本按需清理（与 P1-3 上传键空间一致）。
- `copilot_action_proposal` 与作业无外键/列关联（§3），删除作业不产生悬空提案。
