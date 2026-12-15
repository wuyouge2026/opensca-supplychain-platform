# P0-1 客户级检查表评估 500 修复（`project_id = NULL` 拆箱 NPE）

日期：2026-12-15　范围：`opensca/spring-api`（`web/`、`opensca_scanner/` 未改动）

结论：根因是**可空的项目 ID 被声明成 `long`**（两处），加上一处无条件写入
`"projectId": null` 的请求体。修复后客户级作业（`project_id = NULL`）的
`/autofill` 与 `/report` 不再 500，项目级作业的请求体与结果一字未变。

## 1. 现象（已线上复现，非推测）

| 端点 | 客户级作业 `id=10` | 项目级作业 `id=7` |
| --- | --- | --- |
| `POST /api/checklist/assessments/{id}/autofill` | 500 | 200 |
| `POST /api/checklist/assessments/{id}/report` | 500 | 200 |

`checklist_assessment` 的真实行：`id=10, scope=CUSTOMER, customer_id=3, project_id=NULL`。

线上栈（与本地单测修复前完全一致）：

```
java.lang.NullPointerException: Cannot invoke "java.lang.Long.longValue()" because the return value of
  "com.opensca.api.checklist.ChecklistAssessmentService$AssessmentRow.projectId()" is null
  at ChecklistAssessmentService.assembleEnginePayload(ChecklistAssessmentService.java:804)
  at ChecklistAssessmentService.generateReport(ChecklistAssessmentService.java:812)
```

`/autofill` 的 500 是**同一处缺陷的另一个拆箱点**（`autofill` 调用引擎之前，见下表）。

## 2. 根因

可空值一路被传进不可空的声明，最后一步拆箱：

| 位置（修复前行号） | 声明 | 后果 |
| --- | --- | --- |
| `AssessmentRow.projectId`（1651） | `Long`（**正确**，V20 起 `project_id` 可空） | — |
| `EnginePayload.projectId`（774） | `long`（**错误**） | `assembleEnginePayload:804` 拆箱 NPE → `/report` 500 |
| `ChecklistEngineClient.autofill(long projectId, ...)`（130） | `long`（**错误**） | 调用点 `363` 拆箱 NPE → `/autofill` 500 |
| `autofill` 请求体（132） | 无条件 `body.put("projectId", projectId)` | 即便改成 `Long`，也会发出 `"projectId": null` |

即：`projectId` 在任何一层都没有"可以没有"的表达能力，客户级评估（按客户只做一次、
本来就没有项目）必然炸在链条最后一步。

## 3. 为什么"projectId 可空"是正确语义（安全性论证）

1. **规则判据不吃 `projectId`**：`opensca_scanner/opensca_scanner/core/checklist/autofill.py`
   里 `_rule_above_medium` / `_rule_sca_capability` / … 全部是 `Facts -> AutoFillResult|None`，
   没有任何一条规则读项目；`projectId` 只用于把证据里的 `{projectId}` 占位换成真实项目。
2. **扫描服务端点本就允许缺键**：`POST /internal/checklist/autofill` 的入参是
   `payload: dict[str, Any]`（不是 pydantic 模型），`project_id = payload.get("projectId")`，
   缺键即 `None`；`_resolve_project_placeholder` 在 `None` 时**原样保留占位**（"拿不到项目就不猜"）。
   docstring 写的也是 `{projectId?, facts, items}`。
3. **负载的读取方只有一处需要项目**：`EnginePayload.projectId()` 被 `ReportCompositeService`
   读（项目级综合报告要校验"作业属于该项目"），其余调用方只取 `items/facts/blocks`。

因此项目是**可选上下文**，客户级评估的 `null` 不是缺数据，而是"没有项目"。

## 4. 修复点（精确 diff 区域）

### 4.1 `ChecklistAssessmentService.EnginePayload`：`long` → `Long`

`spring-api/src/main/java/com/opensca/api/checklist/ChecklistAssessmentService.java:784`

```java
public record EnginePayload(long assessmentId, Long projectId, long templateVersionId,
                            Long scanTaskId, List<Map<String, Object>> items,
                            ChecklistFacts facts, Map<String, Object> blocks) {}
```

javadoc 补明：客户级管理评估没有项目（`project_id = NULL`），拆箱会把"没有项目"当成故障；
下游不得直接拆箱。**装配链其余部分一字未改**（`assembleEnginePayload` 仍用
`assessment.projectId()` 构造负载，只是不再拆箱）。

### 4.2 `ChecklistEngineClient.autofill`：`Long` + **缺键而不是 null**

`spring-api/src/main/java/com/opensca/api/checklist/ChecklistEngineClient.java:136`

```java
public Map<String, Object> autofill(Long projectId, Object facts, List<Map<String, Object>> items) {
  Map<String, Object> body = new LinkedHashMap<>();
  if (projectId != null) {
    body.put("projectId", projectId);
  }
  body.put("facts", facts);
  body.put("items", items);
  return postJson(AUTOFILL_PATH, body);
}
```

为什么省略而不是发 `null`：扫描服务侧是 `.get()`，缺键与 null 对它等价；但
`"projectId": null` 对将来收紧成严格 pydantic 模型就是 400，而缺键符合 docstring 的可选约定。

### 4.3 调用点保持不变

`ChecklistAssessmentService.java:363` 仍是 `engineClient.autofill(assessment.projectId(), facts, payloadItems)` ——
`Long` 进 `Long`，没有拆箱。

### 4.4 `ReportCompositeService`：同型拆箱，改为判空 + Long 比较

`spring-api/src/main/java/com/opensca/api/report/ReportCompositeService.java:105`

```java
// payload.projectId() 可空（客户级管理评估没有项目）：先判空/比 Long 再走，
// 绝不写 `payload.projectId() != projectId`——那会拆箱 NPE（2026-12-15 P0-1 同型）。
if (!Long.valueOf(projectId).equals(payload.projectId())) {
  throw new NotFoundException("作业不属于当前项目: " + projectId);
}
```

- 项目级：`Long.valueOf(projectId).equals(非空 Long)` 与原来的 `!=` 完全等价（同值即同结果）。
- 客户级作业被拿到综合报告端点：返回与"项目不符"同一个 **404**，而不是 500。
- 下一行 `loadFindings(payload.projectId(), ...)` 因此只会在非空时执行。

> 这一处是本次审计**新发现**的：任务简报里"`EnginePayload.projectId()` 没有任何调用方读"不成立，
> `ReportCompositeService` 就在读。不改它，客户级综合报告会从 804 行的 NPE 变成 105 行的 NPE。

## 5. 审计：其他 `Long projectId` → 原始类型 的站点

| # | 位置 | 形态 | 判定 | 处置 |
| --- | --- | --- | --- | --- |
| 1 | `EnginePayload.projectId`（784） | 记录字段 `long` ← `AssessmentRow.projectId()` 可空 | **真缺陷**（线上 500 根因） | 改 `Long` + javadoc |
| 2 | `ChecklistEngineClient.autofill`（136） | 方法参数 `long` ← 调用点 363 | **真缺陷**（`/autofill` 500 根因） | 改 `Long` + 条件写键 |
| 3 | `ReportCompositeService`（105） | `payload.projectId() != long projectId` 隐式拆箱 | **同型缺陷**（本次新发现；`projectId` 变可空后立刻可触发） | 判空 + `Long.equals`，客户级 → 404 |
| 4 | `ChecklistAssessmentService.assembleFacts`（770） | `factAssembler.assemble(tenantId, assessment.projectId(), ...)` ← `long tenantId, long projectId` | 当前**不可达**：764 行 `scope=CUSTOMER` 已先 return；`create()`（113-115）强制 PROJECT 必须有 `projectId` | **不改**。`ChecklistFactAssembler.assemble` 的契约本就是"聚合一个项目"，把它改成可空会污染 `ChecklistFactsController` 的 `@RequestParam long projectId`（缺参是 400，不是 NPE）。只有手工改库造出 `scope=PROJECT AND project_id IS NULL` 才会炸，属数据一致性问题 |
| 5 | `bindScan`（287） | `assessment.projectId()` 作 JDBC 参数（无拆箱） | 不 NPE；客户级作业传 NULL → `project_id = NULL` 恒不匹配 → 404「扫描任务不存在」 | **不改**（是功能缺口而非 500，超出 P0-1 范围） |
| 6 | `get()`（261） | `body.put("projectId", assessment.projectId())` | `Map.put` 允许 null，无拆箱 | 不改 |
| 7 | `ChecklistAssessmentController` | `/autofill`、`/report`、`/report/download` 只有 `@PathVariable long id` | 与 project 无关 | 不改 |

审计方法：全仓 grep `projectId()`（46 处主代码命中，逐一按"是否进入原始类型/是否允许 null"过）
与 `long projectId`（仅上面 4 处涉及评估行）。

**顺带记录（未改）**：`assembleFacts` 里 `if ("CUSTOMER".equals(...))` 分支重复写了两次
（764-769），第二段不可达。行为无差异，本次不动，避免混入无关改动。

## 6. 扫描服务契约核查（结论：零改动）

`opensca_scanner/opensca_scanner/service/routers/internal_checklist.py`

| 行 | 内容 | 结论 |
| --- | --- | --- |
| 162-163 | `@router.post("/autofill")` + `def autofill(payload: dict[str, Any])` | **不是 pydantic 模型**，缺键合法 |
| 170-171 | docstring：`{projectId?, facts, items}`；"projectId 用于把证据里的 {projectId} 占位换成真实项目" | 已声明可选 |
| 226 | `project_id = payload.get("projectId")` | 缺键 → `None`，不抛 |
| 529-535 | `_resolve_project_placeholder(..., None)` → 占位原样保留（不猜） | null 安全 |

→ **不需要把模型改成可选**（本来就没有严格模型），`opensca_scanner/` 一行未动。

## 7. 测试（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文）

新增：

- `src/test/java/com/opensca/api/checklist/ChecklistAssessmentCustomerScopeTest.java`（5 个）
  - 客户级装配负载：`projectId` 为 null、不抛 NPE、占位章节仍在
  - 客户级生成报告：不抛 NPE、报告行落库、对象存储收到 docx
  - 客户级自动回填：引擎收到的 `projectId` 为 `null`，返回 `filled=1`
  - **项目级**自动回填：引擎收到 `7L`（行为不变）
  - **项目级**装配负载：`projectId == 7`
  - 假库只回答"作业行"与"条款行"两条查询，`RowMapper` 真跑一遍（作业行映射里就有
    `rs.getObject("project_id") == null ? null : ...`，跳过它等于把修复点测掉）
- `src/test/java/com/opensca/api/checklist/ChecklistEngineClientTest.java`（2 个）
  - `autofill(null, ...)` → 捕获真实请求体：**不含** `projectId` 键；返回值 `filled=1`
  - `autofill(7L, ...)` → 请求体含 `"projectId":7`
  - 用 `MockRestServiceServer` 抓 `RestClient` 实际发出的 JSON（不启动 Spring 上下文）
- `src/test/java/com/opensca/api/checklist/ChecklistFactsFixtures.java`（测试夹具，25 字段显式给值）

修复前的 RED（真实跑出来的，不是推断）：

```
客户级作业_装配引擎负载 → NPE ... AssessmentRow.projectId() is null
                          at ChecklistAssessmentService.assembleEnginePayload(:804)
客户级作业_生成报告       → NPE ... at assembleEnginePayload(:804) ← generateReport(:812)
客户级作业_自动回填       → 引擎未被调用（调用点 363 拆箱即炸）
项目级 2 个用例           → 修复前即通过
```

修复后 GREEN，全量：

```
mvn -B -ntp test  →  Tests run: 758, Failures: 0, Errors: 0, Skipped: 0/4
```

基线 751 run / 0 failures，+7 即 758；4 skipped 仍是既有的 Testcontainers 用例（本机无 Docker）。

## 8. 部署 / 回滚

- 纯 Java 改动：**无 DDL、无迁移、无新增配置项**（V20 已把 `project_id` 放宽为可空）。
- 需要重建 `spring-api` 镜像并重启容器（本次未执行，由用户操作）；扫描服务无需重建。
- 回滚：`git revert` 本 commit 即可（无数据状态变更）。
