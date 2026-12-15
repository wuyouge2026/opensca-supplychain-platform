# 后端能否支撑「完整供应链安全风险评估服务」——只读审计

- 审计日期：2026-12-15
- 审计对象：`spring-api/`（Java 21 + JdbcTemplate + MySQL，Flyway V1–V30），必要时对照 `opensca_scanner/`（Python 服务）与 `web/`
- 基线提交：`83144469`（`git rev-parse --short HEAD`），工作区未改动
- 运行环境：`opensca-spring-api` / `opensca-mysql` / `opensca-minio` / `opensca-api` 均 healthy（审计时），数据库 `opensca` 有真实运行数据
- 审计方式：只读读码（grep/read）+ 只读 SQL（`docker exec opensca-mysql mysql -N -e`）+ 只读 `git log/show`。**未调用任何写接口，未修改源码/配置/容器**

## 0. 结论（先说不好听的）

**PROJECT（单软件）维度的技术评估链是真的通了，而且有真实数据背书。CUSTOMER（客户整体）维度、整改闭环、管理评估生命周期三处是断的，其中两处是运行期 500 级别的硬缺陷，不是「待完善」。**

可以负责地说：

- 「客户 → 项目 → 技术评估（扫描/SBOM/许可证/CVE）→ 报告（标准/综合/检查表）」这条**单项目主线**：代码完整、有测试、库里有 76 次 COMPLETED 扫描、512 条报告、75/76 有 `report.json`，可用。
- 「客户 → 管理评估（按客户一次）→ 客户整体报告」这条**客户主线**：代码写了，但**跑不起来**。证据：库里 4 份评估全是 `DRAFT`、客户级评估（id=10）**0 条应答、0 个绑定扫描、0 条汇总快照**；6 份 `cust:` 客户报告**全部 `assessment_id = NULL`**（即历史上从未成功带进管理评估，全走了「降级为纯技术汇总」分支）。
- 「整改建议与防护措施」：**没有实体**。只有「按 finding 生成、只属创建者本人、零业务回写」的 AI 草稿，加上 finding 的 review/retest 状态；报告里的「风险登记/处置计划/优先级」三章是硬编码 `未填写` 占位。
- 「资产」这一环语义与业务预期不一致：`asset` 表存的是**第三方组件**（name/version/purl/license），不是「被评估的软件系统」；而且 92.7% 的 finding 没有 `asset_id`，资产页的漏洞数还是按「同租户同名组件」串算的。

一句话：**能对外交付「单软件技术评估 + 报告」；不能对外宣称「客户级全流程风险评估服务」。**

### 证据分级（全文统一）

| 标记 | 含义 |
|---|---|
| ✅ 已实测 | 有代码 + 有真实数据/DB 行/日志佐证，能跑通 |
| 🟡 代码在但未验证 | 代码写完了，但无测试覆盖该分支，或库里没有该分支的产物 |
| ❌ 缺失/断开 | 代码路径本身走不通，或压根没有实现 |

---

## 1. 逐环节判定

### 1.1 客户（customer）

| 项 | 结论 | 证据 |
|---|---|---|
| 存在性 | ✅ 有 | `CustomerController`（`/api/customers`，GET/GET{id}/POST/PATCH/DELETE，`spring-api/src/main/java/com/opensca/api/customer/CustomerController.java:32-76`）；`CustomerService`；表 `customer`（`db/migration/V20__customer_dimension.sql:6-20`）；V22 补 4 个网安检查字段（`V22__customer_check_fields.sql`） |
| 完整性 | 🟡 | 增删改查齐；删除有引用保护（`CustomerService.java:200-218`，有软件/评估时 400）；客户→软件挂接 `/customers/{id}/softwares`（`CustomerService.java:225-239`）。**没有**「解绑软件」；项目一旦挂客户，只能挂到另一个客户间接迁走 |
| 校验 | ✅/🟡 | `@NotBlank name`；`code` 缺省自动生成（`CustomerService.java:63-65`，但用 `System.currentTimeMillis()`，同毫秒并发会撞 `code` 唯一键 → 409）；`customer.code` 是**全局唯一**而非租户内唯一（`V20:10`），跨租户撞码 |
| 事务 | ❌ 缺陷 | `@Transactional` 被插到嵌套 `record CreatePayload` 上，`create()` 方法本身**没有事务**（`CustomerService.java:38-51`）——注释与注解被新 record 挤开，重构损伤的典型样本 |
| 实测 | ✅ | 库里 3 个客户；其中 2 个软件未归客户（`project.customer_id IS NULL` 2 行） |

### 1.2 项目（project）

| 项 | 结论 | 证据 |
|---|---|---|
| 存在性 | ✅ 有 | `ProjectController`（`/api/projects`，**只有 GET 列表 / GET{id} / POST**，`project/ProjectController.java:24-38`）；`ProjectService`；表 `project`（`V1__init_core_schema.sql:31-45` + `V20:23-26` 加 `customer_id`） |
| 完整性 | ❌ 缺一半 | **没有 PUT/PATCH/DELETE**。项目名、编号、供应商、负责人、状态、所属客户创建后改不了（只能靠 `/customers/{id}/softwares` 改 `customer_id`）。项目也删不掉——建错项目只能留在库里 |
| 校验 | ✅ | 名称非空；`code` 由名称归一化，中文名会退化成 `project-<ts>`（`ProjectService.java:169-178`）；`project.code` 全局唯一（`V1:36`），跨租户撞码；`customerId` 走 `CustomerScope.requireOwnedCustomer` 校验（`ProjectService.java:119`） |
| 实测 | ✅ | 24 个项目，其中 2 个未归客户 |

### 1.3 资产（asset）

| 项 | 结论 | 证据 |
|---|---|---|
| 存在性 | ✅ 有（但语义是「组件」） | `AssetController`（`/api/assets`，GET/GET{id}/POST/PUT/DELETE，`asset/AssetController.java:26-52`）；表 `asset`（`V1:57-68`）；唯一键 `(project_id,name,version)`（`V27__asset_unique.sql:10-11`） |
| 语义 | ❌ 与业务不符 | 列只有 `name/version/ecosystem/purl/license`。**没有**资产类型（系统/服务器/数据）、**没有**重要性/关键度、**没有**负责人、**没有** `tenant_id`。业务上的「资产」（客户那套 OA 系统）实际落在 `project` 上，`asset` 是扫描出来的组件清单 |
| 自动来源 | ✅ | 扫描回调把 `components[]` 同步成资产（`ScanService.java:426` → `AssetService.syncComponentsFromScan:176-213`），按 (项目,名称,版本) 幂等 |
| 关联完整性 | ❌ 严重 | `finding.asset_id` 由 V26 回填（`V26__finding_asset_link.sql:38-63`）+ 入库解析，但实测 **11,677 条 finding 里 10,824 条 `asset_id IS NULL`（92.7%）**；项目 64 有 10,000 条 finding、**0 个资产**；项目 60 是 895 条 finding / 41 资产 / 仅 323 条挂上 |
| 数据正确性 | ❌ 缺陷 | 资产列表/详情的漏洞数是按 `f.component_name = a.name` + 同租户项目子查询算的（`AssetService.java:47-53`、`73-79`），**没有按 `asset_id`、也没限定到自己项目**。实测三个项目的 `log4j-core` 资产全部显示 `vulns=63`，而按 `asset_id` 真实计数是 17 / 11 / 35 |
| 创建校验 | ❌ 缺陷 | `projectId` 非 `@NotNull`；不传时插入成功（`project_id NULL`），随后 `getAsset(id)` 因租户子句恒假抛 404 → 事务回滚。用户看到的是「资产不存在」而不是「必须选项目」（`AssetService.java:107-133` + `68-84`） |
| 实测 | ✅ | 153 条资产，全部有项目归属；无 `project_id IS NULL` 的历史脏行 |

### 1.4 技术评估（扫描 / SBOM / 许可证 / CVE）

| 项 | 结论 | 证据 |
|---|---|---|
| 扫描入口 | ✅ | `POST /api/scans`（multipart）、`/api/scans/object`（JSON）、`/api/scans/repo`（仓库）；`ScanController.java` + `ScanService`（1,598 行）；表 `scan_task`、`scan_result`、`finding`（`V1:70-124`） |
| 派发 | ✅ | 规则/引擎开关统一 `ScanFlags`（`ScanController.java:329-342`），`null` 时回落全开（`ScanService.java:56-58`），此前「UI 有开关、后端写死 true」已修 |
| 引擎勾选 | ✅ | `ScanEngines.normalize`（`ScanEngines.java`），非法值 400；`enabledEngines` 透传扫描服务（`ScanService.java:797`） |
| 结果入库 | ✅ | 回调 → `applyCallback`（`ScanService.java:386-529`）：状态/进度/summary、`scan_result` upsert、`report` 登记、`finding` 入库、组件→资产、SBOM→拓扑（`component_node/component_edge`，失败只 warn） |
| 幂等 | 🟡 部分 | `scan_result` 用 `ON DUPLICATE KEY`（`:1349-1363`）、`report` 用 `INSERT IGNORE`（`:1382-1392`）、finding 按 (项目,组件,版本,标题) 去重后**改挂**到新任务（`:818-860`）；但 `sbom_record` 是裸 `INSERT`（`:438-443`）——重复回调会插重复 SBOM 行 |
| 并发护栏 | ✅ | 每项目仓库扫描 ≤2、平台上传扫描 ≤3（`ScanService.java:66-69`、`274-309`），超限 429 |
| 取消/删除 | ✅ | `POST /scans/{id}/cancel`（终态 409，`ScanService.java:328-347`）；`DELETE /scans/{id}` 仅终态，显式删子记录（`:349+`） |
| SBOM | ✅ | 列表/上传/比对/下载 + 组件/许可证/漏洞/统计视图（`sbom/SbomController.java:27-72`）；上传必须带 projectId 且校验租户（`SbomService.java:118-137`） |
| 许可证 | ✅ | 策略 CRUD（ADMIN，`LicensePolicyService.java:139-211`）、按项目/租户判定、SPDX 清单、HTML 附录（`LicensePolicyController.java:46-112`）；策略表 `license_policy`（V11） |
| CVE | ✅ | `finding` + `raw_json` + `rule_id`（V18 生成列 `source`）+ VEX 双口径（`VexService`、`/findings/vex/*`）+ 复测 |
| 断裂点 | ❌ | ① 无 `projectId` 的「临时扫描」产出的 finding，**详情页 404**（`FindingService.java:291-310` 要求 `project_id IN (租户项目)`，而列表按 `scanTaskId` 可查（`:103-110`））；这种 finding 也进不了 `/findings/summary` 与统一评分。② 回调无「终态不可回退」守卫（见 #10） |

**实测**：76 COMPLETED / 8 FAILED；finding 11,677 条（OPEN 10,657 / CONFIRMED 507 / FIXED 313 / FALSE_POSITIVE 100 / WONT_FIX 100）；severity：medium 5,427 / high 2,165 / low 2,051 / info 1,474 / critical 560。

### 1.5 管理评估（checklist / compliance）

| 项 | 结论 | 证据 |
|---|---|---|
| 检查表模板 | 🟡 | 导入预览/提交/发布（`ChecklistTemplateController.java:40-78`）；表 `checklist_template(_version/_section/_item)`（V12）；**没有**「列出版本」接口，前端只能手填版本 ID（`web/src/pages/AssessmentCenter.jsx:48` 自述）；**没有**归档接口（`AuthInterceptor.java:64` 宣称「发布/归档」，归档不存在） |
| 作业 | 🟡 | 创建/列表/详情/绑扫描/自动回填/逐条与批量填写/重算/快照/材料缺口/报告章节/报告生成与下载（`ChecklistAssessmentController.java:50-286`）——P0 一项不缺 |
| 客户级作业 | ❌ 断开 | ① `list()` 内 `JOIN project`（`ChecklistAssessmentService.java:211`）把 `scope=CUSTOMER`（`project_id` 为 NULL）的行**全部过滤掉**；② `autofill` 把 `Long projectId=null` 传给 `long` 形参 → **NPE/500**（`:363`）；③ `assembleEnginePayload` 用 `null` 构造 `EnginePayload(long projectId,...)` → **NPE/500**（`:774`、`:804`），客户报告正走这条（`CustomerReportService.java:102-105`） |
| 事实装配 | ✅ | `ChecklistFactAssembler`（项目聚合 / 客户并集 `assembleForCustomer`）；人工事实 `checklist_manual_fact`（V14）；`manualFacts` 读写带类型校验（`:1534-1645`） |
| 口径 | ✅ | 规则/冲突/评分全在 Python（`ChecklistEngineClient` 5 个端点），Java 只取数落库；`NOT_ASSESSED` 不计分母、冲突取更严、否决门独立（V12 注释 + `persistSummary`） |
| 生命周期 | ❌ 缺失 | 表有 `submitted_at/reviewed_at/locked_at`（V12），代码**从不写**（全仓仅 remediation 有 `reviewed_at`）；无 submit/review/lock/reopen 端点；`AuthInterceptor` 自述「仍要补：作业复核/锁定/重开/冲突豁免」（`:65`）；控制器类注释还停留在「本切片尚未实现：填写、证据上传、提交/复核/锁定/重开」（`ChecklistAssessmentController.java:29`，其中填写已实现，注释已腐坏） |
| 证据材料 | ❌ 缺失 | `checklist_evidence` 表建了（`V12:234`），Java **只读不写**（唯一引用在 `:1178` 的装配查询），实测 **0 行**。管理评估无法上传任何佐证材料；`missing-materials` 只能告诉你缺什么，不能补 |
| 等保（compliance） | ❌ 只读透传 | 仅 `GET /api/compliance/controls|baselines|check/{scanTaskId}`（`ComplianceController.java:43-78`），结果**不落库、无历史、不进任何报告**（V1–V30 无 compliance 结果表）；判定输入改为读 `finding`（A3 报告），但输出仍是转手返回。报告服务里没有任何 compliance 引用（`grep compliance *Report*.java` = 0 命中） |
| 实测 | ✅ | 4 份作业全 `DRAFT`；仅 2 份有 summary（id 7/8）；id=10（CUSTOMER）0 应答 0 绑定 0 快照 |

### 1.6 整改建议与防护措施（remediation）

| 项 | 结论 | 证据 |
|---|---|---|
| AI 草稿 | 🟡 | `POST /api/ai/findings/{id}/remediation-drafts` 生成；草稿箱/详情/改正文/审核/删除（`RemediationDraftController.java:45-97`）；表 `remediation_draft`（V6）；**只属创建者本人**、**零业务回写**（V6:1-10 明示） |
| 状态机 | 🟡 | DRAFT → APPROVED/REJECTED/SUPERSEDED（`RemediationDraftService.java:285-294`），与 finding 状态无关 |
| 「整改了多少」 | ❌ 没有 | 全仓没有整改计划/整改任务/责任人/期限实体；唯一可算的指标是 `finding.status` 的 FIXED 计数，以及 `finding_retest.result`。看板的 `compliance_rate` 把 **CONFIRMED（已确认漏洞）也算成「已完成」**（`EnterpriseController.java:107-114`）——把「确认有洞」统计成「合规」，方向是反的 |
| 防护措施 | ❌ 没有 | 无任何「防护措施/加固措施」实体或字段；报告里的「处置计划/优先级」是占位 |
| 报告里的整改章节 | ❌ 占位 | `fillMissingRoots` 给 `risks`（风险登记）、`treatments`（处置计划）、`priorities`（优先级）等 12 个根键补 `未填写` 占位（`ChecklistAssessmentService.java:1360-1392`）——报告能出，但整改章节没有事实源 |
| 复测闭环 | ✅ 已实测 | V16 把复测执行化；`resolveRetestsForScan` 自动比对并回写 FIXED/STILL_PRESENT（`FindingService.java:506-542`），失败/取消也有收口（`:545+`）；库里 `finding_retest` 8 条真实数据 |

### 1.7 报告（report）

| 类型 | 结论 | 证据 | 实测 |
|---|---|---|---|
| 技术标准报告（html/json/pdf） | ✅ | `POST /api/projects/{id}/reports`（`ReportGenerationController.java:35-41` → `ReportGenerationService`）；依赖该项目最近一次 COMPLETED 扫描的 `report.json` | 库里 json 279 / html 55 / pdf 2；75/76 COMPLETED 任务有 `report.json` 行 |
| 综合报告（技术×检查表，docx） | ✅（仅 PROJECT 作业） | `POST /api/projects/{id}/reports/composite`（`ReportCompositeController.java:37-41` → `ReportCompositeService`），强校验 `payload.projectId() == projectId` | 1 份 `composite:8` |
| 检查表报告（docx） | ✅ | `POST /api/checklist/assessments/{id}/report` + 下载 | 10 份 `chk:` |
| 客户整体报告（docx） | 🟡 降级可出、管理评估带不进 | `POST /api/customers/{id}/report`（`CustomerController.java:51-57` → `CustomerReportService`） | 6 份 `cust:`，**assessment_id 全 NULL** |
| 失败语义 | ✅ | 无扫描 400、缺 `report.json` 400、部分格式失败进 `failures` 并照常登记成功项、全失败 502（`ReportGenerationService.java:102-207`） | — |
| 报告中心/下载 | ✅ | 三链归属（`report.customer_id` / `assessment_id→customer` / `scan_task→project→customer`），下载走 MinIO（`ReportService.java:49-75`、`168-190`） | — |
| 证据包 | ❌ 不完整 | ZIP 只打 `report JOIN scan_task` 的技术报告 + SBOM（`EvidenceService.java:206-221`），`chk:` / `composite:` / `cust:` 报告**全部漏掉**——V12 加 `report.assessment_id` 的初衷（`V12:20-21`）在证据中心从未落地 | — |
| 权限 | 🟡 | `report:export` 只对 Copilot 动作生效；人类入口 `POST /projects/{id}/reports`、`/composite`、`GET /reports/{id}/download` 无 `@RequirePermission`（V30 注释自述这是有意为之：`V30:9-13`） | — |

---

## 2. 断裂点清单（按严重度）

> 列：严重度 / 区域 / 现状（证据） / 能否支撑全流程 / 具体缺口

| # | 严重度 | 区域 | 现状（证据） | 能否支撑 | 具体缺口 |
|---|---|---|---|---|---|
| 1 | **P0 阻断** | 管理评估（客户级） | `autofill` 把 `Long projectId=null` 传给 `long` 形参（`ChecklistAssessmentService.java:363`）；`EnginePayload` 的 `projectId` 是 `long`，`new EnginePayload(..., assessment.projectId(), ...)`（`:774`、`:804`）→ 客户级作业必 NPE，被全局兜底成 500「服务端内部错误」（`ApiExceptionHandler.java:151-154`）。实测 id=10 客户级作业 0 应答 0 快照 | ❌ | 客户级评估的自动回填/报告装配必须支持 `projectId` 为空（改 `Long` 或走客户分支），并补 CUSTOMER 分支的单测（现在 `ChecklistAssessmentService` **完全没有测试类**） |
| 2 | **P0 阻断** | 客户整体报告 | 6 份 `cust:` 报告 `assessment_id` 全为 NULL；`CustomerReportService.java:102-105` 一旦真带客户级作业就触发 #1 | ❌ | 客户报告的「1 次管理评估」章节实际上从未产出过；宣称「客户整体报告」前必须修 #1 并做一次真实验证 |
| 3 | **P0 阻断** | 整改/防护措施 | 无实体、无状态机、无统计；报告整改章节为 `未填写` 占位（`:1360-1392`）；AI 草稿零回写（V6:1-10） | ❌ | 需要整改计划/措施实体（责任人、期限、状态、措施内容）+ 与 finding 的关联 + 「已整改率」口径 + 进报告；否则「整改建议与防护措施」只能是文档，不是服务 |
| 4 | **P0 阻断** | 扫描生命周期兜底 | `ScanTaskReaper` 在 `afc84ac3`（客户维度重构）被删且从未恢复；`V17__scan_task_consistency.sql:9` 仍宣称「运行期的自动回收由 ScanTaskReaper 负责（默认 30 分钟）」；Python 守卫注释甚至编造「改为运行期按 status/updated_at 的条件更新」（`opensca_scanner/tests/test_tenant_isolation_guard.py:48-50`）——**没有这段代码**；`CopilotTools.java:684` 至今仍对用户承诺「超过 30 分钟无进展会被自动标记失败」 | ❌ | 卡死任务无人回收：库里还留着 reaper 当年写下的「扫描任务长时间无进展（超过 30 分钟），已自动标记失败」（task 37：2026-09-21 09:45 → 2026-09-24 22:22，共 5,076 分钟，progress 停在 5），而这段文案现在**没有任何写入者**（全仓 grep 只剩文档与测试夹具）；复测会永久停在「复测中」。必须恢复 reaper（含 finding_retest 收口 + 审计） |
| 5 | **P1 高** | 管理评估生命周期 | `submitted_at/reviewed_at/locked_at` 从不写；无提交/复核/锁定/重开端点；4 份作业全 DRAFT | ⚠️ 可填不可定稿 | 评估没有「定稿」概念 → 报告引用的口径随时可变、无冻结、无复核责任链；`AuthInterceptor.java:65` 自认未做 |
| 6 | **P1 高** | 管理评估证据 | `checklist_evidence` 无写入路径（只读 `:1178`），实测 0 行 | ❌ | 等保/检查表最核心的「佐证材料」无法上传归档；证据链只能靠文字结论 |
| 7 | **P1 高** | 资产语义 | `asset` = 组件清单（`V1:57-68`），无类型/关键度/负责人/tenant_id | ⚠️ 组件级可 | 「客户有哪些资产、哪些重要」无法表达；资产重要性加权（V26:5 自述）无从谈起 |
| 8 | **P1 高** | 资产↔风险关联 | 92.7% finding 无 `asset_id`（10,824/11,677）；项目 64 有 1 万条 finding、0 资产 | ⚠️ | 非组件类 finding（文件/配置/IaC）本就该为 NULL（V26:7-10 的设计），但「组件类」的漏挂（项目 60 仅 323/895）意味着资产画像长期不全 |
| 9 | **P1 高** | 资产风险计数错误 | 按同名跨项目聚合（`AssetService.java:47-53`、`73-79`）；实测同一 `log4j-core` 三个项目都显示 63，真实按 asset_id 是 17/11/35 | ❌ 数据不可信 | 资产页数字造假式偏大；应改为 `f.asset_id = a.id`（V26 已有列） |
| 10 | **P1 高** | 扫描回调幂等/状态机 | `applyCallback` 的 UPDATE 无终态守卫（`ScanService.java:397-412`）：连 `result_object_key`、`report_object_keys_json`、`error_message` 都直接覆盖；空状态被当成 `RUNNING`（`:1479-1482`） | ⚠️ | 迟到/重放的 RUNNING 回调会把已完成任务的 `report_object_keys_json` 清成 `[]`（`:400-401`、`:407-408`）并重跑入库/复测收口；`sbom_record` 仍裸 INSERT（`:438-443`），同一回调重复执行会插重复 SBOM 行 |
| 11 | **P1 高** | 回调可靠性 | 扫描服务回调**单次尝试**，失败只记日志（`opensca_scanner/service/routers/scanner.py:130-161`，单次 POST、失败仅记日志）；Java 侧 `pollScannerStatus` **无任何调用方**（`ScanService.java:748`，全仓 grep 仅自身声明） | ❌ | 回调丢一次 = 任务永久卡住；没有轮询兜底、没有重试、没有对账 |
| 12 | **P1 高** | 等保合规 | `GET /api/compliance/check/{scanTaskId}` 实时透传扫描服务（`ComplianceController.java:69-78`），结果不落库、无历史、不进报告 | ⚠️ 只能「看一眼」 | 无法出具等保评估结论、无法复现、无法写进报告；建议建 `compliance_assessment/compliance_result` |
| 13 | **P1 高** | 风险列表数据缺失 | `listFindings` 循环里给局部变量赋值、结果丢弃（`FindingService.java:188-192`）→ 列表接口 `reviews`/`retests` **恒为空**，而 `search` 正常（`:229-232`）；`docs/testing/defects.md:207` 却记载此缺陷「已修复」 | ⚠️ | 列表页看不到复核/复测记录（详情页能看）；且每行白跑 2 条 SQL（N+1 浪费）。是「已修→回归」的实证 |
| 14 | **P1 高** | 项目 CRUD | `ProjectController` 无 PUT/DELETE（`:24-38`） | ⚠️ | 客户挂错、负责人变更、项目作废都做不了；只能靠「挂到另一个客户」硬绕 |
| 15 | **P2 中** | 报告依赖 report.json | 只认 `report.name = 'report.json'` 的行（`ReportGenerationService.java:262-275`）；没有就不出（400） | ⚠️ | MinIO 对象丢失/命名变化即永久无法出报告；没有「从 finding/DB 重新渲染」的兜底 |
| 16 | **P2 中** | 证据中心 | 只打 `report JOIN scan_task`（`EvidenceService.java:206-221`） | ⚠️ | 管理评估报告、综合报告、客户报告都不在证据包里；导出给甲方时缺最关键的管理侧证据 |
| 17 | **P2 中** | 客户级隔离（同租户跨客户） | 报告生成接受任意 `assessmentId`，只校验租户，不校验「该作业属于该客户」（`CustomerReportService.java:102-105` → `requireAssessment` 只看 `tenant_id`，`ChecklistAssessmentService.java:1655-1676`） | ⚠️ | 同一租户下可把 A 客户的管理评估塞进 B 客户的整体报告 |
| 18 | **P2 中** | 租户隔离（审计日志） | `audit_log` 无 `tenant_id`；`listAudits` 无租户谓词（`AuditService.java:88-107`） | ⚠️ | 任一租户的 ADMIN 可看到全部租户的审计（actor/action/target/detail）。同时静态守卫的 `TENANT_BOUND_TABLES` 声明了 `audit_log` 却**未参与判定**（`test_tenant_isolation_guard.py:35-41` vs `:137` 只用 `CORE_TENANT_TABLES`） |
| 19 | **P2 中** | SBOM 对象键 | 上传接受任意 `objectKey`（`SbomService.java:140-147`），下载只校验 sbom 行的项目租户（`:254-264`） | ⚠️ | 可把 `sbom_record.object_key` 指向别人对象键再下载（需猜到键；扫描结果键含随机 16 位，风险中低，但属 IDOR 面） |
| 20 | **P2 中** | 动作权限覆盖 | 权限注解覆盖测试只含 7 个控制器（`PermissionAnnotationCoverageTest.java:54-62`）；`CustomerController`、`ChecklistAssessmentController`、`SbomController`、`ReportController/Generation/Composite`、`ComplianceController` 无动作权限 | ⚠️ | 任何登录 USER 都能删客户、建/改评估作业、上传 SBOM、生成并下载报告；「谁能出报告」不可控 |
| 21 | **P2 中** | 临时扫描 finding | 无项目扫描的 finding 详情 404（`FindingService.java:291-310`），不进 summary/评分 | ⚠️ | 「不选项目先扫一把」的结果看得到列表、点不进详情、也没法复核/复测 |
| 22 | **P3 低** | 统一评分口径 | `overall_avg_score` 仍取 `scan_result.overall_score`（旧引擎分，`EnterpriseController.java:48-57`），未接 V29 统一评分 | ⚠️ | 看板与项目详情页两套分 |
| 23 | **P3 低** | 模板版本可发现性 | 无 `GET /checklist/templates/{id}/versions`；前端只能手填版本 ID（`AssessmentCenter.jsx:48`） | ⚠️ | 建作业易错；多版本时无法选旧版 |
| 24 | **P3 低** | 客户建档事务 | `@Transactional` 挂在 `record CreatePayload` 上（`CustomerService.java:38-44`） | ⚠️ | 客户行与审计日志不在同一事务 |
| 25 | **P3 低** | 文案/腐坏注释 | `EvidenceController.java:55`「拒**绍**导出证据」；`ScanArchiveService.java:6-7`、`ChecklistAssessmentService.java:14-15` 重复 import；`ChecklistAssessmentController.java:29` 过期注释；`ChecklistAssessmentService.java:764-769` 同一 `if` 写两遍 | — | 不影响功能，但误导后续维护 |

---

## 3. 租户 / 资产归属一致性（逐实体）

| 实体 | 归属列 | 强制方式 | 结论 |
|---|---|---|---|
| `customer` | `tenant_id` | 所有 SQL 带 `tenant_id`；跨租户统一 404 | ✅ 一致 |
| `project` | `tenant_id` + `customer_id` | `CustomerScope.requireOwnedCustomer` + `p.tenant_id = ?`；`linkSoftware` 也校验 | ✅ 一致（唯 `code` 全局唯一是瑕疵） |
| `asset` | **无 `tenant_id`** | 一律经 `project_id IN (SELECT id FROM project WHERE tenant_id=?)` | ✅ 读路径一致（`AssetService.java:40-83`）；但**漏洞计数未限定本项目**（见 #9） |
| `scan_task` | `tenant_id`（V4） | 创建时直接落租户；读写按 `tenant_id`，无项目扫描也可见 | ✅ 一致 |
| `finding` | **无 `tenant_id`** | 列表/统计经 `project_id` 子查询；`scanTaskId` 分支经 `assertTaskInTenant` | ⚠️ 双轨：详情只认 `project_id`（临时扫描 404，见 #21） |
| `finding_review` / `finding_retest` | 无（子表） | 经 `finding_id` 父键，父键已过租户 | ✅ 一致 |
| `report` | 无（子表，另有 `customer_id`/`assessment_id`） | 三链 OR 子查询（`ReportService.java:62-74`） | ✅ 一致 |
| `sbom_record` | 无（子表） | `project_id` 子查询；`scan_task_id` 分支仅在列表里与项目并列 | ✅ 一致（对象键校验缺口见 #19） |
| `checklist_assessment` | `tenant_id`（NOT NULL） | `requireAssessment(tenantId, id)` | ✅ 一致；但**不校验 customer 归属**（见 #17） |
| `checklist_response/item/section/evidence` | 无（子表） | 经 `assessment_id`/`version_id` 父键 | ✅（`checklist_evidence` 从未写入） |
| `remediation_draft` | `tenant_id` + `user_id` | 查询同时限定两者 | ✅ 一致（最严格的一处） |
| `audit_log` | **无 `tenant_id`** | 无 | ❌ 跨租户可见（见 #18） |
| `project_risk_score` | `tenant_id` | 写入/查询均带 | ✅ 一致 |
| `terminology_profile` | `tenant_id` NOT NULL | Java 未使用（仅建表） | — 死表 |
| `checklist_veto_gate` | — | **Java 从未引用**（仅 Python 渲染模板有 `veto_gates` 字段） | — 若否定决门要落库评估，此处是空实现 |

---

## 4. 横切风险：逐项 yes/no

### 4.1 扫描生命周期

| 问题 | 答案 | 证据 |
|---|---|---|
| 有 QUEUED→RUNNING→COMPLETED/FAILED/CANCELLED 状态推进？ | **是（仅靠回调）** | `normalizeScannerStatus`（`ScanService.java:1479-1491`）；扫描服务开局/终态各回调一次（`scanner.py:105-127`） |
| 回调幂等？ | **部分** | `scan_result` upsert、`report` INSERT IGNORE、finding 去重改挂；`sbom_record` 裸 INSERT（见 #10） |
| 有状态迁移校验（终态不可回退）？ | **否** | `applyCallback` 无条件 UPDATE；未知/空状态按 RUNNING 处理 |
| 有重试？ | **否** | 扫描侧单次 POST + 仅日志（`scanner.py:161`）；Java 侧无重试队列 |
| 有轮询对账？ | **否** | `pollScannerStatus` 是死代码（无调用方） |
| 有卡死任务回收（reaper）？ | **否** | 类已被删（`git show --name-status afc84ac3` 显示 `D ScanTaskReaper.java`）；V17 迁移、Python 守卫注释、`CopilotTools.java:684` 三处仍宣称它在；库内 task 37 留着它当年写的错误文案（5,076 分钟后才落 FAILED），而该文案已无写入者；全仓唯一 `@Scheduled` 是 Copilot 会话清理 |
| 扫描删除是否清理子记录？ | **是** | `DELETE /api/scans/{id}` 仅终态，显式按序删子表 |

### 4.2 报告生成

| 问题 | 答案 | 证据 |
|---|---|---|
| 标准报告？ | **是** | `ReportGenerationService`（html/json/pdf），75/76 可用 |
| 综合报告？ | **是（仅 PROJECT 作业）** | `ReportCompositeService`；`composite:8` 实测 |
| 客户整体报告？ | **降级是，完整否** | 6 份 `cust:` 全 `assessment_id NULL`（见 #1/#2） |
| PDF？ | **是** | 库里 2 条 `format=pdf`；Playwright/Chromium 已进镜像（`2026-12-15-final-gap-assessment.md:32`） |
| 失败模式清晰？ | **是** | 400/502 + `failures[]` 逐格式原因 |
| 缺 `report.json` 会怎样？ | **400「缺少 report.json，无法生成」** | `ReportGenerationService.java:113-116`；但无 DB 兜底重渲染 |

### 4.3 整改

| 问题 | 答案 | 证据 |
|---|---|---|
| 能生成整改建议？ | **是（AI 草稿，仅本人可见）** | `RemediationDraftService.createDraft` |
| 有状态工作流？ | **有，但只是草稿自己的**（DRAFT/APPROVED/REJECTED/SUPERSEDED） | `V6:23`、`RemediationDraftService.java:285-294` |
| 有统计「整改了多少」？ | **没有**（只有 finding 状态计数，且看板口径还把 CONFIRMED 算作已完成） | `EnterpriseController.java:107-114` |
| 整改能进报告？ | **不能**（章节为占位） | `ChecklistAssessmentService.java:1372-1391` |

### 4.4 检查表/合规

| 问题 | 答案 | 证据 |
|---|---|---|
| 评估有生命周期？ | **仅 DRAFT** | 4/4 DRAFT；无 submit/review/lock |
| 等保基线在？ | **在 Python 侧**（`core/compliance/compliance_baselines.json`，60KB） | Java 只代理 `/compliance/*` |
| 检查结果持久化？ | **检查表：是（`checklist_response`+`summary`）；等保：否** | `checklist_response` 105/6 行；无 compliance 结果表 |
| 快照可复现？ | **是（有 `payload_hash`/`engine_version`）**，但 4 份作业只有 2 份有快照 | `V12:282`、DB 查证 |

---

## 5. 只读手段无法验证的部分（诚实边界）

1. **未实际调用 API**（避免写库/写存储）。#1/#2 的 NPE 是**读码推断**（`Long`→`long` 拆箱），不是日志实证——容器日志 48h 内无相关 500 记录（说明还没人点过客户级作业的「自动回填」）。要坐实，只需对 assessment 10 调一次 `POST /autofill` 观察 500。
2. Python 侧 PDF/等保渲染是否 200：以库内 `format=pdf` 的 2 行报告与项目自述报告为准，未复跑。
3. 前端「无 UI」判断仅基于静态 grep（如 `/checklist/templates/{id}/versions` 无后端实现、版本 ID 手填），未做浏览器端到端。
4. `finding.asset_id` 的 92.7% 空缺中，有多少属「非组件级 finding 本应为 NULL」（V26 设计）无法仅凭 SQL 区分，只按项目抽样（项目 60：895 中 323 已挂）说明组件级也有漏挂。
5. 等保条款（GB/T 22239-2019 那套 8.1.x 条目）的真实覆盖度属内容质量问题：基线 JSON 里有 4 套框架（等保、供应链专项 SC.1–SC.6、金融、基础），但「能不能当等保测评结论用」不在本次代码审计范围。

## 6. 若要「能对外承接」，最小修复顺序

1. 修 #1（`Long` 拆箱 + `EnginePayload.projectId` 可为空 + `list()` 的 INNER JOIN）→ 让客户级管理评估能回填/出报告；补 `ChecklistAssessmentServiceTest`。
2. 修 #4/#11（恢复 reaper + 回调重试/轮询对账）→ 扫描与复测不再永久卡住。
3. 建整改实体（#3）并把 finding→整改→复测→报告串起来；同时修 #9（资产计数按 `asset_id`）与 #13（列表 reviews/retests）。
4. 补管理评估状态机（#5）与证据上传（#6）；等保结果落库（#12）。
5. 再谈「完整服务」：客户级维度的每一环都需要一次真实端到端（不是单元测试）验证后再宣传。
