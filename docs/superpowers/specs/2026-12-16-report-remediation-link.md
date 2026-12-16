# 报告风险登记/处置计划/优先级对接 remediation_plan 实体

- 日期：2026-12-16
- 范围：仅后端 `spring-api/`；未触碰 `web/`、`opensca_scanner/`；未重建镜像/重启容器。
- 迁移：**无**（V33 仍是最新；`remediation_plan` 表 V32 已建好，纯取数与装配改动）。

## 1. 问题

检查表报告（与综合报告共用装配链）的「风险登记（t34）」「处置计划/整改（t42）」
「整改优先级（t45）」三张表此前只走 `fillMissingRoots` 的「未填写」占位（第 3 档兜底）——
即使 `remediation_plan` 里已有真实的整改计划（V32/P1-2 建实体时遗留的"报告装配未接入"，
见 `2026-12-15-p1-2-remediation.md` §5）。

## 2. 改动

`ChecklistAssessmentService` 新增 `buildRemediationBlocks(assessment, tenantId, blocks)`，
插入装配链：`buildRiskBlocks → buildRemediationBlocks → buildStructureBlocks → …`。
由 `reportPlans(assessment, tenantId)` 取数：

- **PROJECT 口径**：`remediation_plan rp LEFT JOIN finding f ON f.id = rp.finding_id`
  `WHERE rp.tenant_id = ? AND rp.project_id = ?`（计划挂项目，不随单次扫描过滤）；
- **CUSTOMER 口径**：`JOIN project p ON p.id = rp.project_id JOIN customer c ON c.id = p.customer_id`
  `WHERE rp.tenant_id = ? AND p.customer_id = ? AND c.tenant_id = ? AND p.tenant_id = ?`
  ——客户聚合与 `resolveCustomerScans` 同款三重租户限定，跨租户计划不可能进入；
- 严重度经 LEFT JOIN 关联发现推导；无关联（或关联丢失）不编造，等级写 `—`；
- 排序：`due_date IS NULL` 靠后、期限早的在前、`rp.id` 稳定排序。

## 3. 行映射（列键与 checklist_template.map.yaml 绑定逐字一致）

### risks（t34 风险登记，13 列）

| 列 | 来源 |
|---|---|
| `no` | `R-01…` 顺序编号 |
| `stage` | 关联发现严重度中文（严重/高/中/低）；无关联空串 |
| `desc` | `plan.title`（truncate 60） |
| `p` / `s` | 空串（可能性/影响评估人不代填） |
| `level` | `■ 严重/高/中/低`；无关联 `—` |
| `exists` | `■ 是`（计划存在即风险存在） |
| `basis` | `关联发现 #<finding_id>`；无关联 `—` |
| `action` | `plan.measures`（truncate 60） |
| `vp` / `vs` / `vlevel` | 空串（残余风险验证不代填） |
| `note` | `状态：<中文状态>`（该表没有独立状态列） |

行集：**未关闭**计划（状态不在 DONE/VERIFIED/CLOSED）；上限 20 行。

### treatments（t42 处置建议，5 列）

| 列 | 来源 |
|---|---|
| `no` | `R-01…`（与 risks 同一序） |
| `strategy` | `■ 缓解/接受/转移/避免`（MITIGATE/ACCEPT/TRANSFER/AVOID，与 web STRATEGY_LABELS 一致） |
| `action` | `plan.measures`（truncate 60）+ `（状态：<中文状态>）`（该表没有状态列，处置证据要可追溯） |
| `owner` | `plan.owner`；空 → `—` |
| `due` | `plan.due_date` 格式 `yyyy-MM-dd`；空 → 空串 |

行集：**全部**计划（含 DONE/VERIFIED/CLOSED）；上限 20 行。

### priorities（t45 优先级，3 列）

| 列 | 来源 |
|---|---|
| `level` | P0/P1/P2：关联严重发现→P0、高危→P1、其余（含无关联）→P2 |
| `item` | `plan.title`（truncate 60） |
| `due` | 同 treatments 的 due 口径 |

行集：**未关闭**计划；上限 10 行。

## 4. 合并优先级（不变）

调用方传入 > 已存 `report_blocks_json` > 自动装配（putIfAbsent）> 「未填写」占位。
自动装配**只补缺**：`risks/treatments/priorities` 任一根键已存在时一字不动；
范围内一条计划都没有时不放空行，仍由 `fillMissingRoots` 兜底占位——
"查了没有计划"与"没得查"都回到原有语义。

## 5. 行数上限

| 表 | 常量 | 上限 |
|---|---|---|
| risks | `RISK_ROW_LIMIT` | 20 |
| treatments | `TREATMENT_ROW_LIMIT` | 20 |
| priorities | `PRIORITY_ROW_LIMIT` | 10 |

截断按排序取前 N（逾期/最早期限优先），计划多的项目不会撑爆 docx。

## 6. 状态与标签口径

- 状态中文：OPEN→待开始、IN_PROGRESS→进行中、DONE→已完成、VERIFIED→已验证、
  CLOSED→已关闭（与 `web/src/pages/RemediationPlans.jsx` 的 STATUS_LABELS 一致；
  未知/混合大小写转大写后查表，未知值原样回显）；
- 策略中文：MITIGATE→缓解、ACCEPT→接受、TRANSFER→转移、AVOID→避免
  （与 web STRATEGY_LABELS 一致）；
- 日期 `yyyy-MM-dd`（`DATE → LocalDate.toString()`），null → 空串；
- 严重度中文沿用既有 `SEVERITY_LABELS`（严重/高/中/低），level 画法与 top_risks 同款（■ 前缀）。

## 7. 测试（`ChecklistRemediationReportBlocksTest`，纯 JUnit5 + Mockito，无 Spring 上下文）

| 用例 | 断言 |
|---|---|
| 有计划 → 三表真实行 | risks/treatments/priorities 按映射逐字段相等，无「未填写」；SQL 带 `rp.tenant_id` + `rp.project_id` |
| 无计划 → 占位回归 | 三表回退「未填写」占位（与改动前行为一致） |
| 人工章节优先 | 调用方给 `risks` → 原样保留；另两表仍自动装配 |
| 客户级聚合 | SQL 带 `p.customer_id` 与三重租户谓词；跨项目计划聚合；已关闭不进 risks |
| 状态过滤 | CLOSED 排除出 risks/priorities，保留在 treatments 且状态可读 |
| 行数上限 | 25 条计划 → risks/treatments=20、priorities=10 |
| 无关联 finding | 行仍生成、level=`—`、basis=`—`、优先级归 P2 |

TDD 记录：先写测试，RED（7 跑 6 失败，1 个是无计划占位的现状回归）→ 实现 → GREEN（7/0/0）。

## 8. 执行结果（2026-12-16，JDK 21）

```text
mvn -B -ntp -Dtest=ChecklistRemediationReportBlocksTest test
Tests run: 7, Failures: 0, Errors: 0, Skipped: 0

mvn -B -ntp test
Tests run: 880, Failures: 0, Errors: 0, Skipped: 4
BUILD SUCCESS（mvn exit=0）
```

基线 869 run / 0 failures / 4 skipped（commit e6bc13ec）；期间主线上并行合入 c9743d01
（备份演练，自带 4 个测试：ScanServiceDispatchConfigTest/ScannerClientTest/AiConfigServiceTest），
869 + 4 + 本次新增 7 = 880 run / 0 failures / 4 skipped，
既有 `ChecklistCustomerReportAggregationTest` / `ChecklistAssessmentCustomerScopeTest` 等回归全绿。

## 9. 范围说明

- 只动报告装配；`remediation_plan` 的 API/状态机/审计（P1-2）不改；
- 报告的 risks 表仍刻意留空 `p/s/vp/vs/vlevel`：可能性/影响与残余风险验证是评估人结论，
  计划实体里没有这些事实，不代填；
- 未做迁移：`remediation_plan` 列已满足本需求（V33 仍为最新）。
