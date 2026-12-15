# 客户级（CUSTOMER）检查表报告聚合取数实施报告（P0-1b）

日期：2026-12-15 ｜ 范围：仅 `spring-api/`（后端；未改动 `web/` 与 `opensca_scanner/`）｜ 基线：`f73eacdc`（P0-1：客户级作业 `project_id` 可空，`/autofill` 已修复）

## 1. 故障与根因

客户级作业 `checklist_assessment.id=10`（`scope=CUSTOMER`、`project_id=NULL`、`customer_id=3`）在 P0-1 修复后：

```
POST /api/checklist/assessments/10/autofill -> 200（filled 5, skipped 4）  ✅
POST /api/checklist/assessments/10/report   -> 400
  报告渲染被拒绝：渲染前校验未通过（5 项）：
  缺少根键: t6；缺少根键: vulns；缺少根键: risk_distribution；
  缺少根键: top_risks；缺少根键: evidence
```

根因不是渲染器，而是**报告装配链只有一个“项目口径”**：

- `buildRiskBlocks(...)` 的发现查询是 `finding.project_id = (SELECT project_id FROM checklist_assessment WHERE id = ?)`；客户级作业的 `project_id` 是 NULL，子查询恒为 NULL → 一行发现都取不到 → `vulns / risk_distribution / top_risks` 三个根键都不生成；
- `evidence` 只来自 `checklist_assessment_scan`（绑定扫描）+ `checklist_evidence` + 人工事实；客户级作业没有绑定扫描 → 空；
- `t6` 由 `mergeEngineCoverage` 从项目发现聚合出来 → 空；
- `fillMissingRoots(...)` 当时只兜底 `standards/products/methods/t28/t46/t5/risks/treatments/cycle_tasks/maturity_stages/priorities/distribution`，不含这五个根键 → 渲染前校验（映射清单 `required_roots`）400 拒回。

语义上客户级评估是**组织级**评估（覆盖该客户名下全部软件），所以正确做法不是“没有数据就不出这几章”，而是把客户名下软件的技术事实聚合起来，产出与项目级同形的五张表。

## 2. 聚合规则（哪些扫描算数、如何去重）

**取数范围**：`assessment.scope == "CUSTOMER"` 时，来源 = 客户名下每个软件**各自最近一次已完成扫描**（`ChecklistAssessmentService.resolveCustomerScans`）：

```sql
SELECT st.id AS scan_task_id, st.project_id, st.status, st.updated_at
FROM scan_task st
JOIN project p ON p.id = st.project_id
JOIN customer c ON c.id = p.customer_id
WHERE p.customer_id = ? AND c.tenant_id = ? AND p.tenant_id = ? AND st.tenant_id = ?
ORDER BY st.project_id, st.updated_at DESC, st.id DESC
```

- **哪些扫描算数**：`UPPER(status) ∈ {COMPLETED, SUCCESS}`（大小写不敏感，与 `ChecklistFactAssembler` 的已完成口径一致）。`RUNNING / QUEUED / FAILED / CREATED` 一律不参与——失败或进行中的扫描 `finding` 可能只入库了一半，拿它当报告基准就是拿半成品下结论。
- **“最近一次”怎么定**：候选集按 `project_id, updated_at DESC, id DESC` 排序，逐项目取**第一条已完成**的扫描。因此“同一软件上更晚的失败扫描”**不会**顶掉更早的已完成扫描；同一时间戳按 id 大者优先（稳定排序）。
- **去重**：一个软件最多贡献一条扫描（`putIfAbsent(projectId)`），所以同一软件的多次扫描不会把同一个漏洞在报告里数成两条。**跨软件不去重**：同一 CVE 出现在两个软件里是两条独立事实（组件、版本、责任软件都不同），报告按两条计——这与“同一软件的重复扫描”是两回事，不能混为一谈。
- **归属判据**：客户口径按 `f.scan_task_id` 归属到选中的扫描；`scan_task_id IS NULL` 的历史发现无法归因到某一次扫描，因此**不计入**客户级报告（项目口径仍按 `project_id` 取、包含它们）。这是有意的取舍：宁可少算不可错算，且该状态应随扫描记录补齐而减少。
- **表格取数**：`finding WHERE f.scan_task_id IN (?,?,…)`（占位符按扫描数生成，值全部走 `PreparedStatement` 参数），排序 `severity`（严重→高→中→低）再按 `id`，与项目级逐字段一致；`vulns` 仍取前 50 条、`top_risks` 仍取前 5 条。
- **行形状不分叉**：项目口径与客户口径共用 `REPORT_FINDING_COLUMNS` + 同一个 `findingMapper()`，两张报告的表格列名/取值只可能有一份定义。

**客户下没有软件 / 没有已完成扫描时不编数**：`reportFindings` 返回空集，装配不抛异常；`ChecklistFactAssembler.assembleForCustomer` 对“客户下还没有软件”不再抛 `IllegalArgumentException`，而是返回**计数全 0** 的事实快照（人工确认事实照常生效）——与项目级“该项目还没有扫描”同口径。报告由占位兜底（见 §3）。

**t6 / t36 同源**：客户级的 `t6`（检测手段/工具链）与 `t36`（风险概要四列）由**同一份聚合发现集**算出（`customerStatsBlocks`），不再走 `facts`（`assembleForCustomer` 的事实是“客户下**全部扫描**的并集”，V20 既有口径，用于判据与得分）。同一张报告里“漏洞清单 3 条、风险概要 0 条”这种自相矛盾因此不会出现。项目级这两张仍走各自原有 SQL，一行未改。

## 3. 占位语义（第 3 档兜底）

`fillMissingRoots` 追加以下默认值（`putIfAbsent`：调用方/人工给的真值优先）：

| 根键 | 占位值 | 含义 |
|---|---|---|
| `t6` | `{toolchain: "暂无数据", detection: "暂无数据"}` | 没有可聚合的扫描，不写“0 条发现”冒充“查过了” |
| `vulns` | 1 行：`component="暂无数据"`，`severity="□ 严重 □ 高 □ 中 □ 低"`，其余 `—` | 空表也要有表头行，模板循环不会渲染空章节 |
| `risk_distribution` | 1 行：`stage="暂无数据"`，`item_count/risky="0"`，`ratio="0%"` | 同上 |
| `top_risks` | 1 行：`desc="暂无数据"`，其余 `—` | 同上 |
| `evidence` | 1 行：`name="暂无数据"`，其余 `—` | 同上 |
| `improve` | `["暂无数据"]` | **顺带补齐**：它同样是映射清单 `required_roots` 的成员，且只在事实有检出时才生成；不兜底的话“空客户能出报告”只差这一张（零数据客户上一版本仍会 400） |

占位文案的取舍：`未填写`（人工没填）与 `暂无数据`（平台没得查/客户还没有数据）分开写，报告里能分辨“缺人工材料”和“客户还没有软件或扫描”。没有采用编一个 `0` 的做法——那会把“没得查”伪装成“查了没有”。

项目级也受益于同一处兜底：一个**没有发现**的项目以前同样会被 400 拒回（缺同样几个根键），现在会渲染出“暂无数据”，与“绝不产半成品”并不冲突（章节存在、内容明示为空）。

## 4. 租户隔离

聚合查询**三重限定当前租户**：`customer.tenant_id`、`project.tenant_id`、`scan_task.tenant_id` 都必须等于 `tenantScope.requireTenantId()`；参数绑定顺序 `customerId, tenantId, tenantId, tenantId`。只靠 `project.customer_id = assessment.customer_id` 不够——作业行与客户行的归属是两次独立写入，历史数据可能不一致。别的租户的项目在 SQL 层就被过滤，服务层拿到的就是空集，报告退化为占位而不是串数据。

## 5. 项目级输出未变（证明）

- `buildStructureBlocks`、`mergeEngineCoverage`、`fillMissingRoots` 的既有条目**代码零改动**（后者只是追加占位）；
- 项目口径的发现 SQL 语义与排序不变，只是把列清单抽成常量与客户口径共用；
- `ChecklistCustomerReportAggregationTest.项目级_章节数据与聚合前一致_且不发客户聚合查询` 断言：`vulns / risk_distribution / top_risks / evidence` 逐字段等于期望值、`t6` 仍来自“发现来源 GROUP BY + 事实快照”、发现查询参数仍是 `[projectId, scanTaskId, scanTaskId]`，且**没有任何**客户聚合查询（`JOIN project p` / `scan_task_id IN (`）被发出。

## 6. 测试证据

纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文。新增 `ChecklistCustomerReportAggregationTest`（5 个用例，假库按 SQL 片段回答并记录 SQL/参数）：

1. `客户级_两个软件都有已完成扫描_发现类章节按聚合结果生成`：2 个软件 × 各自已完成扫描（101/102）→ `vulns` 3 行（行形状逐字段断言）、`risk_distribution` 1/1/1 且 ratio 33%、`top_risks` 2 行、`evidence` 2 行（#101/#102）、`t6/t36` 与清单同源；发现查询参数恰好 `[101, 102]`。
2. `客户级_没有软件_五个根键仍齐全且为暂无数据占位`：**使用真实的 `ChecklistFactAssembler`**（替身会掩盖“空客户抛错”这条真实故障路径），断言事实全 0、五个根键齐全、`improve` 占位、且未发出非法的 `IN ()` 查询。
3. `客户级_扫描未完成的项目被排除_更晚的失败扫描不顶掉已完成扫描`：只选中 101（项目 12 是 `RUNNING`、项目 11 更新的 `FAILED` 不顶掉）。
4. `客户级_聚合查询按当前租户限定_跨租户客户不贡献数据`：SQL 含三层 `tenant_id` 谓词、参数为 `[3, 1, 1, 1]`；结果为空时退化为占位。
5. `项目级_章节数据与聚合前一致_且不发客户聚合查询`：见 §5。

辅助：`ChecklistFactsFixtures.withFindings(critical, high, medium, low)` 新增“有发现”的事实快照，避免测试里用 null 掩盖装配问题。

**全量**：`mvn -B -ntp test` → **763 run / 0 failures / 4 skipped，BUILD SUCCESS**（基线 758/0/4，新增 5 个用例）。

## 7. 边界与后续

1. **报告表格口径 vs 判据/得分口径**：客户级事实快照（`assembleForCustomer`）仍是“客户下全部扫描”的并集（V20 既有口径，影响规则判据与得分）；本次只改**报告表格的取数**。两者数字可能不同，报告里已把能同源的（t6/t36）统一到“最新已完成扫描”，其余以文字标明“技术事实基准”。若以后要求得分也只看最新扫描，属独立变更，需同时改扫描服务侧口径。
2. **t7.sbom_format / t7.graph_updated 客户级仍为 `—`**：这两项的实现是基于 `project_id` 子查询的（`sbomFormat` / `latestScanUpdatedAt`），本次未改（不在被拒的五个根键内，也不是计数型谎言）。补它需要按聚合扫描集重写这两个查询，属后续小项。
3. **现场验证**：本次未重建镜像、未重启容器（按分工由用户执行）。部署后用 `POST /api/checklist/assessments/10/report` 复验，期望 200；同时用 `assessment id=7`（PROJECT）复验仍为 200 且内容不变。
4. **`assembleForCustomer` 不再对“客户下没有软件”抛 400**：`/autofill` 这类入口也会从“400 请先登记软件”变成“200 filled 0”。这是与项目级一致的口径（没有数据 ≠ 错误），但属可感知的接口行为变化，记录在此以便回溯。
