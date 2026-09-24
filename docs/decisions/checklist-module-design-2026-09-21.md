# 供应链安全检查表评估模块 —— 设计文档

| 项目 | 值 |
| --- | --- |
| 目标 | 在现有 OpenSCA 二次开发平台内新增「检查表模板 → 评估作业 → 人工填写 + 技术自动回填 → 冲突检测 → 合成评分 → 报告导出」的完整闭环 |
| 载体 | 工作区 `D:\AI编程项目\供应链`；平台代码 `opensca/`（spring-api / web / opensca_scanner） |
| 依据 | 本会话已确认的背景事实；`opensca/spring-api`、`opensca/web`、`opensca/opensca_scanner` 实际代码；`供应链安全检查表.docx`（106 行样例）、`民航领域供应链安全检查规范.docx` |
| 状态 | **待评审**（仅设计，尚未改动任何代码或数据库） |
| 文档根 | `.project/`（依 `.project/README.md`，不写入 `opensca/docs/`） |

---

## 0. 结论摘要

1. **可行，且不需要"另起一套系统"。** 平台已经具备本模块 80% 的底座：租户隔离（`security/TenantScope.java`）、鉴权（`config/AuthInterceptor.java`）、审计（`audit/AuditService.java`）、对象存储（MinIO + `report/ReportService.java`）、报告渲染（Python `core/report/docx_renderer.py`，docxtpl/Jinja2）、以及四个可直接当"技术事实源"的既有能力（findings / SBOM + 拓扑 / 许可证策略 / 合规基线）。
2. **"检查表评估"本身在平台上是空白**：现有 `compliance` 只做**只读**的静态控制项匹配（`compliance/ComplianceController.java` 仅两个 GET；判定逻辑在扫描服务 `core/compliance/checker.py`），**无人工应答、无落库、不进报告**——这正是本模块要补的核心能力，且必须新建表与写接口。
3. **扫描服务侧几乎不需要为"自动回填"改动**：自动回填所需事实全部落在 MySQL（`finding` / `sbom_record` / `component_node|edge` / `asset` / `license_policy` / `scan_task`），由 Java 侧直接聚合，**不应**为了回填去逐个调用扫描服务（会 N 次跨服务调用并破坏租户边界）。扫描服务只需要为两件事新增能力：**检查表文件解析**（复用已有 `python-docx`，零新依赖）与**新 docx 报告模板渲染**（复用已有 `docxtpl`）。
4. **本设计的四条硬约束**（对应需求的硬要求）：判定优先级 **实测 > 人工**（只可显式豁免、不可静默改写）；**"未评估" ≠ "不符合"**（前者不进分母、进材料缺口清单；后者只用于证据或实测确认不满足）；**否决门 7 项独立于评分**；**签署栏全部参数化**，模板中不出现任何真实人名。
5. **一处必须在 P0 解决的输入缺口**：需求提到的"51 张表报告模板 / 【K】关键项标记 / 7 项否决门 / 23 项二级指标"在本工作区内**找不到权威文件**（已逐一核查根目录 20 个 docx：无一份含 `【K】`、`否决门`、`木桶` 字样，最多 12 张表），必须先拿到模板原件才能冻结报告结构。详见 §10 Q1。

---

## 1. 可行性结论与「复用现有 / 新增」划分

### 1.1 可行性结论

| 能力 | 现状 | 结论 |
| --- | --- | --- |
| 模板版本化 + 历史评估锁定 | 无 | 新建（模板/版本/分组/条款四张表） |
| 人工逐条填写 + 证据 + 进度 | 无 | 新建（应答表 + 证据表） |
| 技术自动回填 | 事实数据齐备，但无"条款 ↔ 事实"映射层 | 新建规则层，**不新建采集能力** |
| 冲突检测（实测优先） | 无 | 新建（在合成引擎内实现，落 `effective_verdict` + `conflict_flag`） |
| 合成评分 / 材料缺口 / 成熟度木桶 | 无（现有 `scan_result.overall_score` 是扫描侧 0–100 风险分，口径完全不同，**不可混用**） | 新建独立引擎，独立落库 |
| 报告导出 docx | 已有 docxtpl 流水线 + 3 个模板（`templates/docx/{default,dbll,financial}_template.docx`） | 复用流水线与占位符风格，新增 1 个模板 + 1 个内部渲染端点 |
| 报告/证据登记与下载 | `report` 表 + `ReportService.openDownload` + EvidenceCenter ZIP 打包 | 直接复用，仅补一列 `assessment_id` 让检查表报告可被证据中心收口 |
| 租户隔离 / 鉴权 / 审计 | 完备且 fail-closed | 直接复用，写操作全部补审计动作 |
| 离线可部署 | 现有约束：无公网依赖 | 本设计不引入任何公网服务；仅可能新增 1 个纯 Python 包（openpyxl，见 §10 Q7） |

### 1.2 可直接复用清单（**不要重复造**）

| 复用对象 | 具体位置 | 复用方式 | 注意点 |
| --- | --- | --- | --- |
| 租户归属判定 | `security/TenantScope.java`（`requireTenantId()` 缺租户即拒）、`security/TenantContext.java` | 所有新查询按 `tenant_id` 过滤；作业表冗余存 `tenant_id` 避免 join | 本模块**不新增**租户判定实现 |
| 管理员判权 | `security/AdminGuard.java` | 模板发布、版本锁定、复核、解锁等敏感动作走 `requireAdmin()` | 现有仅 ADMIN/USER 两角色，见 §10 Q9 |
| 鉴权与单前门 | `config/AuthInterceptor.java`（对 `/api/**` 强制鉴权；`/api/internal/**` 仅接受 `X-Internal-Token`，未配置即 503） | 新接口挂在 `/api/checklist/**` 下自动受保护；**不要**新增免鉴权路径 | 若需 ADMIN 专属前缀，可加入 `ADMIN_ENDPOINTS` 映射 |
| 审计留痕 | `audit/AuditService.java`（`record(actor, action, targetType, targetId, detail)`；受审计开关约束，但 `UPDATE_SYSTEM_CONFIG` 例外） | 每个写接口调用一次；动作用 `CHECKLIST_*` 命名（见 §4.5） | 不要在事务外记审计，避免"写了数据没留痕" |
| 技术事实：漏洞 | `finding` 表（`severity` / `status` / `vex_status` / `component_name` / `component_version`），`finding/VexService.java`（VEX，V8 迁移） | 直接 SQL 聚合（按 project_id + severity 计数） | `vex_status` 默认 `NOT_STARTED`，"未判定"不等于"不受影响" |
| 技术事实：SBOM | `sbom_record`（V1）+ `sbom/SbomService.java` | 判断"是否开展成分分析" | 一条记录即可证明"已开展" |
| 技术事实：依赖拓扑 | `component_node`（V10）、`component_edge`（V9）、`graph/GraphService.java` | 判断"是否掌握依赖关系/构成图谱" | 用节点/边数量与深度，不要判定"正确性" |
| 技术事实：许可证 | `license/licensePolicyService.evaluate(projectId)` → ALLOW/REVIEW/DENY + `undeclared` + `reason` + `matchedRule` | 直接调用服务方法（同进程），不重新实现 SPDX 解析 | 红线：未命中规则→REVIEW；未声明许可证→REVIEW |
| 技术事实：资产清单 | `asset/AssetService.java`、`ScanService.java:210` 调用 `syncComponentsFromScan` | 判断"组件台账/来源掌握程度"（purl 覆盖率） | `asset` 无唯一约束，需按 project_id 过滤 |
| 合规基线（只读） | `compliance/ComplianceController.java`、`opensca_scanner/core/compliance/checker.py`、`compliance_baselines.json` | 可作为**补充参考**并列展示 | **已有缺陷**：`checker.py` 默认 `baseline_id="dbll"`，而 JSON 里 id 是 `dbll_v2` → 默认调用会静默回落到旧 YAML 分支。本模块**不依赖**该接口做回填（P1 可单独修） |
| 报告登记与下载 | `report` 表、`report/ReportService.java`（租户校验 + MinIO 流式 + 按扩展名推断 MediaType） | 检查表报告同样登记到 `report`，下载复用 `openDownload` | `EvidenceService` 用 `report JOIN scan_task` 归集，`scan_task_id=NULL` 的检查表报告会被漏掉 → 需按 §7.4 小改 |
| 报告渲染 | `core/report/docx_renderer.py`（docxtpl + python-docx）、`templates/docx/*.docx` | 新模板沿用 `{{ 占位符 }}` 风格；表格用 `{%tr %}` 行循环 | 现有 3 个模板内 **0 张表**，表格靠占位符整块注入；51 表模板需改为模板内建表 |
| 证据打包 | `evidence/EvidenceService.java`（项目级 ZIP、`manifest.json`、租户二次校验、流式写不落盘） | 复用其流式导出与清单思路 | 现有清单只含 report + sbom，本模块报告需纳入 |
| 前端骨架 | `web/src/App.jsx`（懒加载 + `ChunkErrorBoundary`）、`web/src/components/Layout.jsx`（导航分组）、MUI | 新页面按同样的 `lazyPage()` + `ProtectedRoute` 模式挂载 | 导航建议放到 `合规与审计` 分组 |

### 1.3 必须新增清单

| 新增项 | 类型 | 说明 |
| --- | --- | --- |
| `com.opensca.api.checklist` 包 | Java | 模板/作业/应答/规则/合成/报告 6 个服务 + 3 个控制器 |
| `V12__checklist_assessment.sql` + `db/rollback/V12__checklist_assessment.rollback.sql` | DDL | 成对交付，见 §3.4 |
| `report.assessment_id` 列 | DDL | 让检查表报告可被证据中心与报告中心按作业归集 |
| 4 个前端页面 + `web/src/api/checklist.js` | 前端 | 见 §2.2 |
| `opensca_scanner/core/checklist/importer.py` + 内部端点 | Python | 解析 docx 表格（复用 `python-docx`）→ 结构化条款 |
| `opensca_scanner/service/routers/internal_checklist.py` + 模板 `templates/docx/checklist_template.docx` | Python | 按作业快照渲染整合报告 |
| 术语替换规则表（2 张表） | DDL + Java | 去领域化，见 §3.1 |

### 1.4 明确不做（YAGNI）

- ❌ 不新建"第二套扫描/事实采集"能力：一切技术事实只从既有表读。
- ❌ 不把 `compliance` 改造成可写的检查表引擎（会造成两套"合规"并存、口径打架）；它继续只读，本模块独立。
- ❌ 不做跨租户/跨产品的模板共享市场。
- ❌ 不做在线协同编辑（多人同时编辑同一条款），只用"保存时版本校验 + 后写覆盖 + 审计留痕"。
- ❌ 不做通用工作流引擎，状态机硬编码在服务层（6 个状态足够）。

---

## 2. 模块边界与命名

### 2.1 后端命名

| 层 | 名称 | 说明 |
| --- | --- | --- |
| 包 | `com.opensca.api.checklist` | 与既有单域名包风格一致（`finding` / `license` / `evidence`），且与 `compliance` 明确区分 |
| 控制器 | `ChecklistTemplateController` → `/api/checklist/templates`、`/api/checklist/versions`、`/api/checklist/terminology-profiles` | 模板与版本、术语表 |
| 控制器 | `ChecklistAssessmentController` → `/api/checklist/assessments` | 作业、填写、证据、状态流转、冲突豁免 |
| 控制器 | `ChecklistScoringController` → `/api/checklist/assessments/{id}/summary|missing-materials|report` | 合成结果与报告（只读 + 导出） |
| 服务 | `ChecklistTemplateService` / `ChecklistAssessmentService` / `ChecklistResponseService`（含批量） / `ChecklistEvidenceService` / `ChecklistAutoFillService` / `ChecklistScoringEngine`（纯函数） / `ChecklistReportService` | 引擎与 IO 分离，便于单测锁定计分口径 |
| 规则 | `checklist/rules/AutoFillRule`（接口）+ `rules/impl/*`（12 条）+ `rules/AutoFillFacts`（项目级事实聚合 DTO） | 规则即代码，注册表按 `auto_rule_code` 查 |
| DTO | `ChecklistDto`（模板/版本/分组/条款/应答/摘要） | 与现有 `*Dto.java` 风格一致 |

### 2.2 前端命名

| 路由 | 页面文件 | 职责 |
| --- | --- | --- |
| `/checklist/templates` | `ChecklistTemplateCenter.jsx` | 模板列表、导入向导（上传 → 解析预览 → 术语替换确认 → 发布）、版本列表 |
| `/checklist/templates/:id` | `ChecklistTemplateDetail.jsx` | 版本对比、条款树只读预览、术语替换表维护、发布/归档 |
| `/assessments` | `AssessmentCenter.jsx` | 作业列表（项目、模板版本、进度、状态、冲突数）、新建作业 |
| `/assessments/:id` | `AssessmentDetail.jsx` | Tab：概览 / 逐条填写 / 冲突 / 材料缺口 / 报告与签署栏 |

导航挂载：`web/src/components/Layout.jsx` 的 `合规与审计` 分组下新增 `检查表评估`（`/assessments`）与 `检查表模板`（`/checklist/templates`）。

### 2.3 扫描服务侧：是否需要改动

| 事项 | 是否需要改扫描服务 | 结论与理由 |
| --- | --- | --- |
| 自动回填（12 条规则） | **不需要** | 事实全在 MySQL；跨服务逐个取数会放大延迟并绕过租户过滤 |
| 冲突检测 / 评分 / 材料缺口 / 成熟度 | **不需要** | 纯计算，输入是文件内数据 + MySQL 事实 |
| 合规基线参考展示 | 不需要（复用现有只读接口 `/api/compliance/check/{scanTaskId}`） | 若要用，注意 §1.2 的 baseline id 不一致问题 |
| **检查表文件解析**（docx→条款） | **需要新增** | Java 侧无 POI/docx 依赖（`pom.xml` 仅有 web/jdbc/validation/redis/flyway/minio/jjwt），无法解析；Python 侧已有 `python-docx==1.2.0`，零新依赖 |
| **docx 报告渲染** | **需要新增** | 报告渲染流水线本来就在 Python（`core/report/docx_renderer.py`）；且 `service/routers/` 下**没有**独立的"渲染报告"端点（报告只在 `scanner.py` 的任务流水线中产出）→ 需新增 `internal_checklist.py` 内部端点 |
| 附件上传 | 不需要 | MinIO 写入在 Java 侧（`ScanService.uploadToMinio`、`BinaryService`），新模块自己写 MinIO 即可 |

### 2.4 数据流（文字时序）

```
① 模板导入  浏览器 → POST /api/checklist/templates/import/preview (multipart)
                    → Java 存 MinIO 草稿对象 → 调 Python /api/internal/checklist/parse
                    → 返回 {sections[], items[], substitutions[], warnings[]}
           浏览器确认 → POST .../import/commit（携带 objectKey + 逐条确认结果）
                    → Java 落 checklist_template / _version / _section / _item（事务）
② 建作业    POST /api/checklist/assessments {projectId, templateVersionId}
                    → 落 checklist_assessment；绑定 1..n 个 scan_task（checklist_assessment_scan）
③ 自动回填  POST /api/checklist/assessments/{id}/autofill
                    → Java 聚合 AutoFillFacts（MySQL 一次算好） → 12 条规则求值
                    → 仅写 machine_verdict/machine_evidence；人工值不受影响（幂等）
④ 人工填写  PUT .../responses/{itemId}、POST .../responses:batch
                    → 落 verdict/situation/证据 → 立即算 effective_verdict + conflict_flag
⑤ 合成      POST .../submit  → ChecklistScoringEngine 全量重算 → checklist_assessment_summary（冻结快照）
⑥ 报告      POST .../report → Java 组装 context（只读快照）→ Python docx 渲染
                    → 存 MinIO → 写 report 行（assessment_id）→ 审计
```

---

## 3. 数据模型

### 3.1 表清单总览

| # | 表 | 用途 | 是否新增 | 规模估算 |
| --- | --- | --- | --- | --- |
| 1 | `checklist_template` | 检查表（逻辑主体） | 新增 | 个位数 |
| 2 | `checklist_template_version` | 模板版本（含来源文件、术语档案、分级阈值、锁定态） | 新增 | 每模板 1–5 行 |
| 3 | `checklist_section` | 分组树（检查域 / 一级分类 / 二级分类） | 新增 | 每版本 ~40 行 |
| 4 | `checklist_item` | 条款（版本内不可变快照，含原文与替换后文本） | 新增 | 每版本 ~105 行 |
| 5 | `terminology_profile` | 术语替换档案 | 新增 | 个位数 |
| 6 | `terminology_rule` | 替换规则（pattern → replacement） | 新增 | 每档案 10–50 行 |
| 7 | `checklist_veto_gate` | 否决门定义（默认 7 项，随版本走） | 新增 | 每版本 7 行 |
| 8 | `checklist_assessment` | 评估作业 | 新增 | 每项目 1–n 行 |
| 9 | `checklist_assessment_scan` | 作业 ↔ 扫描任务 | 新增 | 每作业 1–n 行 |
| 10 | `checklist_response` | 逐条应答（人工 + 机器 + 生效值 + 冲突） | 新增 | 每作业 ~105 行 |
| 11 | `checklist_evidence` | 条款证据（平台引用 / 附件 / 文本） | 新增 | 每作业 0–300 行 |
| 12 | `checklist_assessment_summary` | 合成结果快照（报告口径冻结） | 新增 | 每作业 1 行 |
| 13 | `report.assessment_id`（加列） | 检查表报告归属作业 | 改既有表 | — |

> 状态流转事件**不新增表**：`AuditService.record(..., targetType='checklist_assessment', targetId=id, detail)` 已能支撑"评估时间线"展示（现有 183 条审计记录的同一机制）。

### 3.2 关键字段（只列承载约束的字段）

**`checklist_template`**

| 字段 | 类型 | 约束/说明 |
| --- | --- | --- |
| `id` | BIGINT PK AI | |
| `tenant_id` | BIGINT NOT NULL | FK → `tenant(id)`；本模块所有表的租户锚点 |
| `code` | VARCHAR(100) NOT NULL | 业务唯一键 |
| `name` | VARCHAR(200) NOT NULL | |
| `domain_label` | VARCHAR(80) NOT NULL DEFAULT '' | 来源领域（如"民航"），仅作展示，**不影响**条款文本 |
| `status` | VARCHAR(32) NOT NULL DEFAULT 'ACTIVE' | ACTIVE/ARCHIVED |
| | | `UNIQUE KEY uk_checklist_template (tenant_id, code)` |

**`checklist_template_version`**

| 字段 | 类型 | 约束/说明 |
| --- | --- | --- |
| `template_id` | BIGINT NOT NULL | FK → `checklist_template(id)` |
| `version_no` | INT NOT NULL | 每模板自增 |
| `status` | VARCHAR(32) NOT NULL DEFAULT 'DRAFT' | DRAFT/RELEASED/ARCHIVED |
| `source_object_key` | VARCHAR(500) NOT NULL | MinIO 原始导入文件 |
| `source_checksum` | CHAR(64) NOT NULL | 原文件 sha256（幂等导入 + 可复核） |
| `source_format` | VARCHAR(16) NOT NULL | docx/xlsx |
| `terminology_profile_id` | BIGINT NULL | FK → `terminology_profile(id)`；NULL = 不做替换 |
| `scale_json` | JSON NULL | 成熟度木桶阈值（分级维度 + 各档下限），随版本冻结 |
| `veto_mode` | VARCHAR(16) NOT NULL DEFAULT 'ALL_PASS' | 否决门口径（ALL_PASS = 7 项全过） |
| `item_count` | INT NOT NULL DEFAULT 0 | 落库校验用（样例 = 105） |
| `released_at` / `released_by` | TIMESTAMP NULL / VARCHAR(120) NULL | 发布留痕 |
| `locked_at` | TIMESTAMP NULL | 非空即视为**条款不可变**（服务层所有写路径必须校验） |
| | | `UNIQUE KEY uk_version_no (template_id, version_no)`；`INDEX idx_version_status (template_id, status)` |

**`checklist_section`**

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `version_id` | BIGINT NOT NULL | FK → `checklist_template_version(id)`，`ON DELETE CASCADE`（版本未发布可重导） |
| `parent_id` | BIGINT NULL | 自引用 FK；NULL = 检查域（level 0） |
| `level` | TINYINT NOT NULL | 0=检查域 / 1=一级分类 / 2=二级分类 |
| `name` | VARCHAR(200) NOT NULL | 样例中 level 0 为 `安全管理/供应关系管理/供应活动管理`，level 1 为 `供应链安全制度/供应关系管理制度/…`，level 2 为 `主体管理责任/部门协调配合/…` |
| `path` | VARCHAR(500) NOT NULL | 物化路径 `域/一级/二级`，用于分组导航与汇总保序 |
| `sort_order` | INT NOT NULL DEFAULT 0 | 按模板行序生成 |
| | | `UNIQUE KEY uk_section_path (version_id, path)`；`INDEX idx_section_order (version_id, sort_order)` |

**`checklist_item`**（版本内不可变）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `version_id` | BIGINT NOT NULL | FK |
| `section_id` | BIGINT NOT NULL | FK → `checklist_section(id)`，指向 level 2（若无二级分类则指 level 1） |
| `item_no` | VARCHAR(24) NOT NULL | 条款号，导入时按 `域/一级/二级/序号` 生成稳定编号（样例无原生编号，由导入器生成） |
| `sort_order` | INT NOT NULL | 模板行序（报告逐条表按此排） |
| `category` | VARCHAR(16) NOT NULL | `MANAGEMENT` / `TECHNICAL` / `DATA`（样例中为"管理/技术"；文本"数据"按枚举第三值） |
| `content` | TEXT NOT NULL | **应用术语替换后**的检查内容（用于填写界面与报告） |
| `content_raw` | TEXT NOT NULL | 原文（复核与合规留证） |
| `situation_note` | TEXT NULL | 模板"情况说明"列的预置文本（样例中该列**为空**，故这是可选增强） |
| `material_request` | TEXT NULL | 「需被评估方提供的材料/证据要求」；模板无此列时为 NULL，可由评估人在模板编辑中补充。用于材料缺口清单的可读化 |
| `is_key` | TINYINT(1) NOT NULL DEFAULT 0 | 【K】关键项：参与筛选与高亮，**明确不额外加权** |
| `is_veto_gate_linked` | TINYINT(1) NOT NULL DEFAULT 0 | 供否决门 `pass_condition_json` 引用 |
| `auto_rule_code` | VARCHAR(64) NULL | 关联自动回填规则（NULL = 纯人工条款） |
| `full_score` | DECIMAL(4,2) NOT NULL DEFAULT 2.00 | 满分固定 2，**显式落库**以便未来口径变更时可追溯旧作业口径 |
| | | `UNIQUE KEY uk_item_no (version_id, item_no)`；`INDEX idx_item_tree (version_id, section_id, sort_order)` |

**`terminology_profile` / `terminology_rule`**

| 表 | 字段 | 说明 |
| --- | --- | --- |
| `terminology_profile` | `id`, `tenant_id` NOT NULL FK, `code`, `name`, `note` | `UNIQUE (tenant_id, code)` |
| `terminology_rule` | `id`, `profile_id` FK `ON DELETE CASCADE`, `pattern` VARCHAR(200), `replacement` VARCHAR(200), `is_regex` TINYINT(1) DEFAULT 0, `sort_order` INT, `hit_count` INT DEFAULT 0 | `UNIQUE (profile_id, pattern)` |

替换语义：中文无词边界，采用**最长匹配优先**（同长度按 `sort_order`）；只替换 `content`/`situation_note`，`content_raw` 永远保留原文。样例中的真实命中点举例：`中国民用航空管理局`→`行业主管部门`、`各地区管理局`→`行业主管部门派出机构`、`税务机关`→`行政主管部门`、`税务系统`→`业务系统`、`民航`→`行业`（见 §附录 A 的样例取证）。

**`checklist_veto_gate`**

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `version_id` | BIGINT NOT NULL | FK |
| `code` / `name` / `description` | VARCHAR(64)/VARCHAR(200)/TEXT | 7 项否决门定义 |
| `pass_condition_json` | JSON NOT NULL | 判据，如 `{"items":["IT-003","IT-041"],"all_verdict_in":["CONFORM"]}` 或 `{"rule":"NO_CRITICAL_FINDING"}` |
| `sort_order` | INT NOT NULL | 报告内顺序 |
| | | `UNIQUE (version_id, code)` |

> `pass_condition_json` 的两种形态覆盖两类门：**条款聚合型**（由应答派生）与**技术事实型**（由自动事实派生，例如"无 critical 漏洞"）。这样 7 项门既独立于评分，又不脱离证据。

**`checklist_assessment`**

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `tenant_id` | BIGINT NOT NULL | 冗余但必需：所有列表/统计直接用租户过滤，不 join `project` |
| `project_id` | BIGINT NOT NULL | FK → `project(id)` |
| `template_version_id` | BIGINT NOT NULL | FK；**历史评估锁定到当时版本**的落地点 |
| `name` | VARCHAR(200) NOT NULL | |
| `assessor_org` | VARCHAR(200) NOT NULL DEFAULT '' | 被评估方单位（报告封面用） |
| `status` | VARCHAR(32) NOT NULL DEFAULT 'DRAFT' | DRAFT/IN_PROGRESS/SUBMITTED/REVIEWED/LOCKED/ARCHIVED |
| `signer_json` | JSON NULL | 签署栏参数（见 §7.3） |
| `started_at` / `submitted_at` / `reviewed_at` / `locked_at` / `locked_by` | — | 状态机时间戳 |
| `report_object_key` / `report_generated_at` | VARCHAR(500) NULL / TIMESTAMP NULL | 最近一次导出 |
| `row_version` | INT NOT NULL DEFAULT 0 | 乐观锁，防连点/多标签页覆盖 |
| | | `INDEX idx_assessment_tenant_status (tenant_id, status)`；`INDEX idx_assessment_project (tenant_id, project_id)` |

**`checklist_assessment_scan`**

| 字段 | 说明 |
| --- | --- |
| `assessment_id` FK, `scan_task_id` FK → `scan_task(id)`, `is_primary` TINYINT(1) DEFAULT 0, `bound_at`, `bound_by` | `UNIQUE (assessment_id, scan_task_id)`；绑定前必须校验 `scan_task → project` 属于当前租户（复用 `ComplianceService.scannerTaskIdForTenant` 的同一 SQL 模式）；多扫描时，**同一条款取"最近一次成功扫描"作为事实基准**（`scan_task.status` + `updated_at` 排序），并在证据里注明用的是哪次 |

**`checklist_response`**（核心表）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `assessment_id` | BIGINT NOT NULL | FK `ON DELETE CASCADE` |
| `item_id` | BIGINT NOT NULL | FK → `checklist_item(id)` |
| `verdict` | VARCHAR(16) NOT NULL DEFAULT 'NOT_ASSESSED' | 人工判定：`CONFORM / PARTIAL / NON_CONFORM / NOT_APPLICABLE / NOT_ASSESSED` |
| `situation_note` | TEXT NULL | 情况说明（人工填写） |
| `responder` | VARCHAR(120) NULL | 应答人 |
| `responded_at` | TIMESTAMP NULL | 应答时间 |
| `machine_verdict` | VARCHAR(16) NULL | 机器判定：`CONFORM / PARTIAL / NON_CONFORM`，**NULL = 技术侧无事实（不预填）** |
| `machine_rule_code` | VARCHAR(64) NULL | 命中规则 |
| `machine_reason` | VARCHAR(500) NULL | 人类可读理由（报告用） |
| `machine_evidence_json` | JSON NULL | 证据引用数组：`[{"type":"FINDING_LIST","severity":"medium","count":51,"url":"/api/findings?..."}]` |
| `effective_verdict` | VARCHAR(16) NOT NULL DEFAULT 'NOT_ASSESSED' | **生效判定**（冲突裁决结果），落库以便报告/统计稳定复现 |
| `conflict_flag` | TINYINT(1) NOT NULL DEFAULT 0 | |
| `conflict_type` | VARCHAR(24) NULL | `MACHINE_STRICTER / HUMAN_STRICTER / NA_DISPUTED` |
| `conflict_reason` | VARCHAR(500) NULL | 冲突说明（自动生成） |
| `waived_by` / `waived_reason` / `waived_at` | VARCHAR(120) / VARCHAR(500) / TIMESTAMP NULL | 显式豁免（**不能**改写生效值，只能标注；见 §6.1） |
| `score` | DECIMAL(4,2) NULL | 生效判定对应得分（0/1/2）；不适用/未评估为 NULL |
| `reviewer` / `review_comment` / `reviewed_at` | — | 复核留痕 |
| `updated_at` / `updated_by` | — | |
| | | `UNIQUE KEY uk_response (assessment_id, item_id)`（**核心唯一约束**，保证一条条款一行、可 upsert）<br>`INDEX idx_response_verdict (assessment_id, verdict)`<br>`INDEX idx_response_conflict (assessment_id, conflict_flag)` |

**`checklist_evidence`**

| 字段 | 说明 |
| --- | --- |
| `assessment_id` FK, `item_id` FK, `evidence_type` VARCHAR(16)（`PLATFORM_REF` / `ATTACHMENT` / `TEXT`） | |
| `ref_type` VARCHAR(24) NULL（`FINDING` / `FINDING_LIST` / `SCAN_TASK` / `ASSET` / `SBOM` / `REPORT` / `GRAPH` / `LICENSE_EVAL` / `COMPLIANCE`）、`ref_id` BIGINT NULL | 多态引用：**不建** FK 到 `finding/asset/...`（目标表多、易引发级联误删）；读取时按 `ref_type` 二次做租户校验 |
| `object_key` VARCHAR(500) NULL、`file_name`、`content_type`、`size_bytes`、`checksum` | 附件形态（MinIO），走 `uploads/checklist/{assessmentId}/...` 前缀；沿用 `BinaryService.sanitizeFilename` 的清洗思路 |
| `note` TEXT、`uploaded_by`、`created_at` | |
| | `INDEX idx_evidence_item (assessment_id, item_id)`、`INDEX idx_evidence_ref (ref_type, ref_id)` |

**`checklist_assessment_summary`**（报告口径冻结）

| 字段 | 说明 |
| --- | --- |
| `assessment_id` FK | `UNIQUE KEY uk_summary_assessment (assessment_id)` |
| `computed_at`、`template_version_id`、`engine_version` VARCHAR(24) | `engine_version` 让口径演进可追溯（改了算法必须升版本） |
| `item_total` / `applicable_total` / `assessed_total` / `not_assessed_total` / `not_applicable_total` | 分母可视化 |
| `earned_score` / `full_score` / `score_rate` DECIMAL | 计分 |
| `coverage_rate` DECIMAL | **评估覆盖率** = `assessed_total / (assessed_total + not_assessed_total)`；防"少填多得"（§6.3） |
| `conclusion` VARCHAR(32) | `PASS / CONDITIONAL / FAIL`（由覆盖率 + 得分率 + 否决门共同决定，阈值随版本/系统设置） |
| `veto_passed` TINYINT(1)、`veto_json` JSON | 7 项逐项 `{code, passed, reason, evidence}` |
| `maturity_level` VARCHAR(32)、`maturity_json` JSON | 木桶结果 + 各维度明细 |
| `missing_material_json` JSON | 材料缺口清单（按域→一级→二级分组） |
| `conflict_count` / `waived_count` | |
| `section_scores_json` JSON | 各子模块得分率 |
| `payload_hash` CHAR(64) | 快照内容 hash，导出报告时写入审计，支持"同输入同输出"复核 |

### 3.3 与既有表的外键关系

```
tenant ──┬─> checklist_template ──> checklist_template_version ──┬─> checklist_section (parent_id 自引用)
         ├─> terminology_profile ──> terminology_rule             ├─> checklist_item
         ├─> checklist_assessment ─┬─> project(id)                 └─> checklist_veto_gate
         │                         ├─> checklist_template_version
         │                         ├─> checklist_assessment_scan ──> scan_task(id)
         │                         ├─> checklist_response ──> checklist_item(id)
         │                         ├─> checklist_evidence (多态 ref，无 FK)
         │                         └─> checklist_assessment_summary
         └─> report(assessment_id → checklist_assessment.id)   ← 既有表加列
```

| 关系 | 约束 | 理由 |
| --- | --- | --- |
| 全部新表 → `tenant` | FK + NOT NULL（作业与模板） | 租户是硬边界，缺失即拒绝（与 `TenantScope` 的 fail-closed 一致） |
| `checklist_assessment.project_id` → `project` | FK（**RESTRICT**，不级联删除） | 删项目不应静默丢掉评估历史；要删必须先归档作业 |
| `checklist_response.assessment_id` → `checklist_assessment` | FK `ON DELETE CASCADE` | 应答是作业的从属数据，删作业即删应答（草稿清理） |
| `checklist_item.version_id` → `version` | FK（RESTRICT） | 已发布版本被作业引用后不可删（服务层 + 锁标志双重保护） |
| `checklist_evidence.item_id` → `checklist_item` | FK | 证据必须挂在真实条款上 |
| `report.assessment_id` → `checklist_assessment` | FK NULL 允许 | 既有 12 类报告 `scan_task_id` 不为空，检查表报告为 NULL，两者并存 |

### 3.4 `V12__checklist_assessment.sql` 与对应回滚要点

**迁移文件**：`opensca/spring-api/src/main/resources/db/migration/V12__checklist_assessment.sql`
**回滚文件**：`opensca/spring-api/src/main/resources/db/rollback/V12__checklist_assessment.rollback.sql`（沿用既有命名与"手工执行 + 先备份 `scripts/backup.sh`"的注释头风格）

| 顺序 | 语句组 | 关键点 |
| --- | --- | --- |
| 1 | `CREATE TABLE terminology_profile` / `terminology_rule` | 先建被引用方 |
| 2 | `CREATE TABLE checklist_template` | 唯一键 `(tenant_id, code)` |
| 3 | `CREATE TABLE checklist_template_version` | FK → template；唯一 `(template_id, version_no)` |
| 4 | `CREATE TABLE checklist_section` | FK → version（CASCADE）；自引用 FK `parent_id` |
| 5 | `CREATE TABLE checklist_item` | FK → version / section；唯一 `(version_id, item_no)` |
| 6 | `CREATE TABLE checklist_veto_gate` | FK → version；唯一 `(version_id, code)` |
| 7 | `CREATE TABLE checklist_assessment` | FK → tenant / project / template_version |
| 8 | `CREATE TABLE checklist_assessment_scan` | FK → assessment（CASCADE）/ scan_task；唯一 `(assessment_id, scan_task_id)` |
| 9 | `CREATE TABLE checklist_response` | FK → assessment（CASCADE）/ item；**唯一 `(assessment_id, item_id)`** |
| 10 | `CREATE TABLE checklist_evidence` | FK → assessment（CASCADE）/ item |
| 11 | `CREATE TABLE checklist_assessment_summary` | FK → assessment（CASCADE）；唯一 `(assessment_id)` |
| 12 | `ALTER TABLE report ADD COLUMN assessment_id BIGINT NULL` + `ADD CONSTRAINT fk_report_assessment` + `CREATE INDEX idx_report_assessment` | 允许 NULL，既有行不受影响 |
| 13 | 数据初始化（可选）：为 `default` 租户插入一套 `terminology_profile`（民航→通用）与示例规则 | **只插入不覆盖**（沿用 `LicensePolicyService.applyDefaultTemplate()` 的"只补缺失"原则） |

**回滚要点（顺序与迁移严格相反）**

| 顺序 | 语句 | 注意 |
| --- | --- | --- |
| 1 | `ALTER TABLE report DROP FOREIGN KEY fk_report_assessment;` → `DROP INDEX idx_report_assessment` → `DROP COLUMN assessment_id;` | 先解约束再删列；检查表报告对象仍留在 MinIO 与 `report` 行中（`object_key` 唯一约束不受影响） |
| 2 | `DROP TABLE checklist_assessment_summary` | |
| 3 | `DROP TABLE checklist_evidence` | **人工上传的附件对象在 MinIO 不会被删**——回滚脚本头必须显式警告：附件是不可从别处重建的原始材料，回滚前先导出 ZIP |
| 4 | `DROP TABLE checklist_response` | 人工应答与冲突豁免将丢失；但状态流转已在 `audit_log`（`CHECKLIST_*`），可部分追溯 |
| 5 | `DROP TABLE checklist_assessment_scan` | |
| 6 | `DROP TABLE checklist_assessment` | |
| 7 | `DROP TABLE checklist_veto_gate` | |
| 8 | `DROP TABLE checklist_item` | |
| 9 | `DROP TABLE checklist_section` | |
| 10 | `DROP TABLE checklist_template_version` | **模板条文本身可从原始导入文件重建**（`source_object_key` 仍在 MinIO）——回滚脚本需提示"重建所需的原始 docx 路径清单"应先导出；同理 `terminology_profile`/`rule` 是**人工配置**、删掉即丢，需先备份 |
| 11 | `DROP TABLE checklist_template` | |
| 12 | `DROP TABLE terminology_rule` → `DROP TABLE terminology_profile` | 顺序不可颠倒（FK） |

> 与既有仓库一致的约定：迁移与回滚**成对**交付（现有 V1–V11 中 V3–V11 共 9 份回滚，V1/V2 缺回滚是本仓库的既有欠账，本模块不应延续该欠账）。

### 3.5 约束设计取舍（"为什么"）

| 决策 | 备选 | 选择理由 |
| --- | --- | --- |
| 条款文本双存 `content` + `content_raw` | 只存一份 | 术语替换后不可逆（`税务机关`→`行政主管部门` 无法回推），合规复核需要原文；双存成本仅 105×2 行文本 |
| 满分显式落库 `full_score` | 硬编码 2 | 口径变更（如客户后续要求关键项 3 分）时，历史作业仍可复现当时口径 |
| `effective_verdict` 落库 | 每次查询实时算 | 报告必须"取数即定型"；否则规则微调会让已签署报告对不上 |
| 证据多态引用不加 FK | 每种 ref 建一张桥表 | 目标表 8+ 种，桥表数量爆炸且新增类型需改 DDL；租户在读取时二次校验（同 `EvidenceService.requireProject` 思路） |
| 版本未发布才允许重导（`locked_at`） | 任何状态都可改 | "历史评估锁定到当时版本"是硬要求；把可变性收敛到"发布前" |
| `not_assessed` 作为 DB 默认值 | 默认 NULL | 与"缺材料≠不符合"的语义一致：默认是**未填**，而不是任何负面结论 |

---

## 4. API 契约

### 4.1 通用约定

| 项 | 约定 |
| --- | --- |
| 前缀 | 全部在 `/api/checklist/**`（自动受 `AuthInterceptor` 保护）；不新增免鉴权路径 |
| 租户 | 每个接口第一件事 `tenantScope.requireTenantId()`；资源查找 SQL 一律带 `tenant_id` 或经 `project` 归属过滤；越权与不存在**返回同一错误**（沿用 `EvidenceService.requireProject` 的做法） |
| 分页 | Query：`page`（1 起，默认 1）、`size`（默认 50，上限 200）；响应 `{ total, page, size, items: [] }`；排序由服务端固定（条款按 `sort_order`），不接受客户端任意排序 |
| 批量 | `POST .../responses:batch`，单次 ≤ 200 条；**部分成功**语义（`{saved, failed:[{itemId, reason}]}`），理由：批量置"不适用"被个别条款的规则挡住时，不应让 199 条白做；`audit_log.detail` 同时记 `saved/failed` 计数 |
| 幂等 | `autofill`、`summary` 可重复调用且结果一致；`import/commit` 以 `source_checksum` 去重（同 checksum 已存在则返回既有版本 id，不新建） |
| 并发 | 写应答携带 `rowVersion`（作业级）或使用 `updated_at` 比较；不一致返回 409，让前端刷新而不是静默覆盖 |
| 错误 | 沿用 `common/ApiExceptionHandler` 的 JSON 结构 `{error, code}`；不泄漏技术堆栈 |
| 校验 | 请求体用 `jakarta.validation` 注解（`spring-boot-starter-validation` 已在 `pom.xml`） |

### 4.2 模板与版本

| 方法 | 路径 | 请求要点 | 响应要点 | 权限 |
| --- | --- | --- | --- | --- |
| POST | `/api/checklist/templates/import/preview` | multipart `file` + `profileCode?` + `templateCode?` | `{ objectKey, checksum, format, sections[], items[], substitutions:[{pattern,replacement,count}], warnings[], itemCount }`（**不落库**） | ADMIN |
| POST | `/api/checklist/templates/import/commit` | `{ templateCode, templateName, domainLabel, objectKey, checksum, profileCode?, versionNote?, items[], sections[] }` | `{ templateId, versionId, itemCount }`；同 checksum 幂等返回 | ADMIN |
| GET | `/api/checklist/templates` | `page/size/status/q` | 模板列表 + 各模板最新版本号 | 登录用户 |
| GET | `/api/checklist/templates/{id}/versions` | — | 版本列表（含 `itemCount/status/releasedAt/terminologyProfile`） | 登录用户 |
| GET | `/api/checklist/versions/{versionId}/sections` | — | 分组树（含每节点条款数） | 登录用户 |
| GET | `/api/checklist/versions/{versionId}/items` | `sectionId/category/isKey/withRaw/page/size` | 条款分页（`withRaw=true` 才返回 `contentRaw`） | 登录用户 |
| POST | `/api/checklist/versions/{versionId}/release` | `{ scaleJson, vetoGates:[{code,name,description,passConditionJson}] }` | 发布后的版本（写 `locked_at`） | ADMIN |
| POST | `/api/checklist/versions/{versionId}/archive` | — | 归档（已被作业引用时禁止删除，只允许归档） | ADMIN |
| PUT | `/api/checklist/items/{itemId}/material-request` | `{ materialRequest }` | 仅 **DRAFT** 版本可改 | ADMIN |
| GET/PUT/POST/DELETE | `/api/checklist/terminology-profiles[/{id}][/rules]` | 档案与规则 CRUD | 变更后**不追溯**已发布版本的 `content`，只影响后续导入 | ADMIN |

### 4.3 作业、填写与证据

| 方法 | 路径 | 请求/响应要点 | 权限 |
| --- | --- | --- | --- |
| POST | `/api/checklist/assessments` | `{ projectId, templateVersionId, name, assessorOrg }` → 作业头；版本必须 RELEASED | 登录用户（写） |
| GET | `/api/checklist/assessments` | `projectId/status/page/size` → 列表含 `progress{assessed,total}, conflictCount, status` | 登录用户 |
| GET | `/api/checklist/assessments/{id}` | 作业头 + 模板版本 + 分组树（含每节点进度/冲突数）+ 状态机可达动作 | 登录用户 |
| POST | `/api/checklist/assessments/{id}/scans` | `{ scanTaskId, isPrimary }`；校验 `scan_task → project` 属本租户 | 登录用户 |
| DELETE | `/api/checklist/assessments/{id}/scans/{scanTaskId}` | 解绑；已合成后解绑需先回退到 IN_PROGRESS | 登录用户 |
| POST | `/api/checklist/assessments/{id}/autofill` | `{ itemIds?: [], overwriteHuman?: false }`；**默认不覆盖人工值** | 登录用户 |
| GET | `/api/checklist/assessments/{id}/responses` | `sectionId/verdict/conflict/isKey/page/size` → 应答分页（含机器判定与证据引用） | 登录用户 |
| PUT | `/api/checklist/assessments/{id}/responses/{itemId}` | `{ verdict, situationNote, responder, rowVersion }` → 返回更新后的 `effectiveVerdict/conflictFlag/score` | 登录用户（LOCKED 时 403） |
| POST | `/api/checklist/assessments/{id}/responses:batch` | `{ items:[{itemId, verdict|situationNote|responder}], rowVersion }` | 登录用户 |
| POST | `/api/checklist/assessments/{id}/evidence` | `{ itemId, evidenceType, refType?, refId?, objectKey?, fileName?, note? }` | 登录用户 |
| POST | `/api/checklist/assessments/{id}/evidence/upload` | multipart `file` + `itemId`；大小上限沿用配置（参考 `BinaryService` 的 `maxSizeBytes` 与 `MaxUploadSizeExceededException` 处理） | 登录用户 |
| POST | `/api/checklist/assessments/{id}/submit` | 前置校验：无"必答未答"条款（若版本配置了必答）→ 状态 `SUBMITTED` | 登录用户 |
| POST | `/api/checklist/assessments/{id}/review` | `{ comment }` → `REVIEWED` | ADMIN |
| POST | `/api/checklist/assessments/{id}/lock` | → `LOCKED`（此后应答只读） | ADMIN |
| POST | `/api/checklist/assessments/{id}/reopen` | `{ reason }`（必填）→ 回到 `IN_PROGRESS`；审计记录理由 | ADMIN |
| POST | `/api/checklist/assessments/{id}/conflicts/{itemId}/waive` | `{ reason }` → 记 `waived_*`，**不改** `effective_verdict` | ADMIN |

### 4.4 合成与报告

| 方法 | 路径 | 说明 | 权限 |
| --- | --- | --- | --- |
| GET | `/api/checklist/assessments/{id}/summary` | 返回快照；不存在则实时算（不落库）并标注 `persisted=false` | 登录用户 |
| POST | `/api/checklist/assessments/{id}/summary:recompute` | 强制重算并落库（`engine_version` 记录） | 登录用户（LOCKED 后仅 ADMIN） |
| GET | `/api/checklist/assessments/{id}/missing-materials` | 材料缺口清单（未评估条款按域/一级/二级分组，含 `materialRequest`） | 登录用户 |
| POST | `/api/checklist/assessments/{id}/report` | `{ signerJson? }` → 生成 docx，写 MinIO + `report` 行 | 登录用户 |
| GET | `/api/checklist/assessments/{id}/report/download` | 复用 `ReportService.openDownload`（流式 + 租户校验） | 登录用户 |
| GET | `/api/checklist/assessments/{id}/report/preview-context` | 返回渲染上下文 JSON（**不生成文件**），供前端"报告预览"页 | 登录用户 |

### 4.5 权限矩阵与审计动作

| 动作 | USER | ADMIN | 审计 `action` | `target_type` |
| --- | --- | --- | --- | --- |
| 模板导入 / 发布 / 归档 / 术语表维护 / `material-request` 编辑 | ✗ | ✓ | `CHECKLIST_TEMPLATE_IMPORT` / `CHECKLIST_VERSION_RELEASE` / `CHECKLIST_VERSION_ARCHIVE` / `CHECKLIST_TERMINOLOGY_UPSERT` / `CHECKLIST_ITEM_PATCH` | `checklist_template_version` |
| 建作业 / 绑扫描 / 自动回填 / 填答 / 传附件 / 提交 | ✓ | ✓ | `CHECKLIST_ASSESSMENT_CREATE` / `CHECKLIST_SCAN_BIND` / `CHECKLIST_AUTOFILL_RUN` / `CHECKLIST_RESPONSE_SAVE` / `CHECKLIST_RESPONSE_BATCH` / `CHECKLIST_EVIDENCE_ADD` / `CHECKLIST_ASSESSMENT_SUBMIT` | `checklist_assessment` |
| 复核 / 锁定 / 重开 / 冲突豁免 | ✗（403） | ✓ | `CHECKLIST_ASSESSMENT_REVIEW` / `CHECKLIST_ASSESSMENT_LOCK` / `CHECKLIST_ASSESSMENT_REOPEN` / `CHECKLIST_CONFLICT_WAIVE` | `checklist_assessment` |
| 合成重算 / 报告导出 | ✓ | ✓ | `CHECKLIST_SUMMARY_RECOMPUTE` / `CHECKLIST_REPORT_EXPORT` | `checklist_assessment` |

> 审计写入统一走 `AuditService.record(...)`，`detail` 至少含：作业 id、状态前后值、`engine_version`、`payload_hash`（导出时）。

---

## 5. 自动回填规则表

### 5.1 规则表（条款特征 → 数据来源 → 判定规则 → 证据链接）

约定：**机器判定只有三态** `CONFORM / PARTIAL / NON_CONFORM`；**"技术侧没有该数据"一律不写机器判定**（保持 `NOT_ASSESSED`），绝不因为"查不到"就判 `NON_CONFORM`。

| # | 条款特征（样例中真实条款对应） | 数据来源（表 / 服务） | 判定规则 | 证据链接形式（写入 `machine_evidence_json`） |
| --- | --- | --- | --- | --- |
| R1 | "是否使用存在高危漏洞/停止维护的组件"、"组件安全检测" | `finding(severity, component_name, component_version)` + `scan_task` | `count(critical+high) > 0` → `NON_CONFORM`；`=0` 且存在成功扫描 → `CONFORM`；无成功扫描 → 不预填 | `{type:FINDING_LIST, severity:high, count:N, url:/api/findings?projectId=..&severity=high}` |
| R2 | "是否含中危以上漏洞"（对应客户用例：人填符合、实测 51 条中危以上） | `finding(severity)` | `count(critical+high+medium) > 0` → `NON_CONFORM`（并因此触发 **MACHINE_STRICTER 冲突**）；`=0` 且已扫描 → `CONFORM` | `{type:FINDING_LIST, severity:medium, count:N, sample:[前 5 条 title/component]}` |
| R3 | "是否开展成分分析、掌握依赖关系"（SBOM） | `sbom_record` + `component_node` | 有 `sbom_record` → `CONFORM`；无 SBOM 但 `component_node` 有节点 → `PARTIAL`；都无 → 不预填 | `{type:SBOM, count:N, url:/api/sbom?projectId=..}` |
| R4 | "是否构建软件构成图谱，可追溯至第一级供应链厂商" | `component_edge` / `graph/GraphService` | 有边且可达深度 ≥2 → `CONFORM`；仅有节点无边 → `PARTIAL`；无边无节点 → 不预填 | `{type:GRAPH, nodeCount, edgeCount, maxDepth, url:/topology/{projectId}}` |
| R5 | "开源许可证是否完整规范 / 许可协议管理" | `license/licensePolicyService.evaluate(projectId)` | `deny>0` 或 `undeclared>0` → `NON_CONFORM`；`deny=0 且 review>0` → `PARTIAL`；`deny=review=0 且 allow>0` → `CONFORM`；`total=0` → 不预填 | `{type:LICENSE_EVAL, deny, review, allow, undeclared, url:/license-policy}` |
| R6 | "是否开展源代码安全审计" | `finding` 来源含 SAST（`SEMGREP`）+ `scan_task.summary_json` | 存在 SAST 引擎结果记录 → `CONFORM`；否则**不预填**（"没做审计"属材料侧事实，不由技术侧断言） | `{type:SCAN_TASK, engine:SEMGREP, taskId, url:/scans/{id}}` |
| R7 | "是否检测恶意组件 / 防投毒、依赖混淆" | `finding.rule_id`（前缀 `MALICIOUS` / `AI_MALICIOUS`） | 命中 → `NON_CONFORM`；有扫描且无命中 → `CONFORM` | `{type:FINDING_LIST, rulePrefix:MALICIOUS, count:N}` |
| R8 | "是否检测密钥/敏感信息泄露" | `finding`（`SECRET` 类） | 命中 → `NON_CONFORM`；有相应引擎结果且无命中 → `CONFORM` | `{type:FINDING_LIST, rulePrefix:SECRET, count:N}` |
| R9 | "是否掌握组件台账/来源（供应商、作者）" | `asset(purl, license, ecosystem)` + `supplier` + `project.supplier_name` | `purl` 覆盖率 ≥90% → `CONFORM`；50–90% → `PARTIAL`；<50% → 不预填 | `{type:ASSET_COVERAGE, total, withPurl, ratio}` |
| R10 | "是否对已知漏洞开展复核 / 已判定可利用性" | `finding.vex_status`（V8） | 高危以上 finding 中 `vex_status != NOT_STARTED` 占比 100% → `CONFORM`；0<占比<100% → `PARTIAL`；占比 0 或无效漏洞 → 不预填 | `{type:VEX_COVERAGE, highTotal, judged, ratio, url:/reviews}` |
| R11 | "是否关注组件生命周期/停止维护风险" | `finding`（`ACTIVITY` / `LIFECYCLE` 类） | 命中 → `NON_CONFORM`；有相应引擎结果且无命中 → `CONFORM` | `{type:FINDING_LIST, rulePrefix:LIFECYCLE, count:N}` |
| R12 | "是否开展二进制/固件成分分析"（若模板含该条款） | `binary` 相关结果 / `scan_task` | 存在二进制扫描结果 → `CONFORM`；否则不预填 | `{type:BINARY, taskId, url:/binary}` |
| **R0（红线）** | 一切"是否制定制度 / 是否有预案 / 是否开展培训 / 是否签订协议 / 是否定期监督检查 / 是否设立负责人"类条款 | **无技术事实源** | **永不自动判定**；`auto_rule_code = NULL`，始终保持 `NOT_ASSESSED`，由人工填写或进入材料缺口清单 | — |

**为什么 R0 必须显式列出**：需求与样例中，绝大多数条款是"制度存在性"判断（例："被检测单位是否制定知识产权管理制度"、"是否明确不同等级安全事件的报告、处置和响应流程"）。技术工具**没有**能力证明制度不存在；把这些判成"不符合"会直接违反"缺材料≠不符合"的语义红线，也会给客户造成错误结论。

### 5.2 规则引擎实现位置

> **本节的“位置”已被 §D.9 的决策取代（2026-09-21）**：规则判据/冲突消解/评分/文档读写
> **统一留在扫描服务的 `core/checklist/`**（单一实现），Java 侧只做事实聚合、落库、判权、
> 审计与编排。原因：`spring-api/pom.xml` 无任何 docx 库，且口径已在 Python 侧用真实 105 条
> × 5 版报告验证过；两处各写一遍必然漂移。下表其余各行（幂等/触发时机/可测性）仍然适用。

| 事项 | 设计 |
| --- | --- |
| 位置 | Java，`checklist/ChecklistAutoFillService.java` + `checklist/rules/AutoFillRule` 实现类；**不在扫描服务**（事实在 MySQL，跨服务逐个取数会 N 次调用且绕过租户过滤） |
| 事实聚合 | 一次算好 `AutoFillFacts`：`{severityCounts, rulePrefixHits, sbomCount, graphStats, licenseEval, assetCoverage, vexCoverage, scanEngines, binaryCount}`，按 `project_id` 依 §5.1 中"多扫描取最近一次成功扫描"的规则确定基准扫描 |
| 幂等 | 只写 `machine_*` 字段；`overwriteHuman=false`（默认）时不动 `verdict`；重复执行结果一致 |
| 触发时机 | ① 作业绑定扫描后（可自动触发一次）② 用户点"重新回填" ③ 扫描任务完成后（若该 scan_task 已绑定作业，可在 `ScannerCallbackController` 回调路径追加一次轻量触发） |
| 可测性 | 每条规则配单测：给定 facts → 期望 `(verdict, evidence)`；**R0 类条款的单测断言"永不产生机器判定"** |

---

## 6. 合成引擎

引擎位置：`checklist/ChecklistScoringEngine.java`（**纯函数**：输入 = `version + sections + items + responses + vetoGates + facts`，输出 = summary 对象；不接触 DB / 不接触 HTTP）。

### 6.1 判定优先级与冲突检测（硬要求落地）

**优先级：实测事实 > 人工填写。** 裁定规则（对每条条款）：

| 情形 | `effective_verdict` | `conflict_flag` / `conflict_type` | 说明 |
| --- | --- | --- | --- |
| `machine = NULL`（R0 类或未扫描） | `= human` | 0 / NULL | 无实测事实，以人工为准 |
| `machine = NULL` 且 `human = NOT_ASSESSED` | `NOT_ASSESSED` | 0 / NULL | 计入材料缺口，**不计入分母** |
| `human = NOT_ASSESSED` 且 `machine` 有值 | `= machine` | 0 / NULL | 自动预填视为"已评估"（有实测依据） |
| `human ∈ {CONFORM, PARTIAL, NON_CONFORM}` 且 `machine = human` | `= human` | 0 / NULL | 一致 |
| `human ∈ {CONFORM, PARTIAL}` 且 `machine = NON_CONFORM` | **`NON_CONFORM`（实测优先）** | 1 / `MACHINE_STRICTER` | **客户用例**：人填"不含中危以上漏洞=符合"，实测 51 条中危以上 → 判不符合并在报告标记冲突 |
| `human = NON_CONFORM` 且 `machine ∈ {CONFORM, PARTIAL}` | `= human`（取更严） | 1 / `HUMAN_STRICTER` | 人工更严时**不**被机器放宽（防止"实测说没事"抹掉人工发现） |
| `human = NOT_APPLICABLE` 且 `machine` 有值 | `= machine` | 1 / `NA_DISPUTED` | "不适用"会移出分母，等同于自我豁免；有实测事实时不允许静默生效，必须标冲突 |
| `human = NOT_APPLICABLE` 且 `machine = NULL` | `NOT_APPLICABLE` | 0 / NULL | 允许，但审计记录（影响分母，见 §10 Q4） |

一句话口径：**`effective_verdict = max(severity(human), severity(machine))`，其中 `severity(NON_CONFORM)=2 > PARTIAL=1 > CONFORM=0`，`NOT_APPLICABLE`/`NOT_ASSESSED` 不参与取严但会按上表单独处理。**

**冲突的呈现（三处，缺一不可）**

1. 填写工作台：条款卡片红边 + 徽标"实测更严"+ 可折叠的机器证据（点击跳转风险中心/报告）；
2. 冲突清单 Tab：按 `conflict_type` 分组，支持"提交豁免"（ADMIN）——**豁免只写 `waived_*`，绝不改写 `effective_verdict`**，报告里同时出现"生效判定=不符合"与"已豁免：理由/人/时间"，实现"以实测为准"不可绕过；
3. 报告：逐条判定表新增"实测结论 / 冲突"列 + 独立"判定冲突明细"表（见 §7.5）。

### 6.2 计分与分母（必须与定稿报告一致）

| 规则 | 实现 |
| --- | --- |
| 每条满分 2 | `item.full_score = 2.00`（落库） |
| 符合 2 / 部分符合 1 / 不符合 0 | `scoreOf(v) = 2 / 1 / 0`；`NOT_APPLICABLE`、`NOT_ASSESSED` → `NULL` |
| 【K】关键项不额外加权 | `is_key` **只**影响界面高亮、筛选与报告标注；乘数恒为 1（单测断言：含 K 与不含 K 的同构数据得分率相同） |
| "不适用"不计入分母 | `applicable_total = count(effective ∈ {CONFORM, PARTIAL, NON_CONFORM})` |
| "未评估"不计入分母 | 同上：`NOT_ASSESSED` 被排除在 `applicable_total` 之外，只进 `not_assessed_total` |
| 子模块得分率 | `rate(section) = earned(section) / (2 × applicable(section))`；分母为 0 时输出 `null` 而非 0（避免"没填的模块得分 0%"这种误导） |
| 模块合计 | `earned_total = Σ earned(section)`、`full_total = Σ 2×applicable(section)`、`rate = earned_total / full_total` |
| 口径版本 | `summary.engine_version` + `payload_hash` 落库，报告导出时写入审计 |

### 6.3 覆盖率（本设计新增的强制指标，防"少填多得"）

"未评估不进分母"会带来可被利用的失真：只填 5 条答对的条款，得分率 100%。因此 summary **必须**同时输出：

```
coverage_rate = assessed_total / (assessed_total + not_assessed_total)   // 不含"不适用"
```

`conclusion` 判定（顺序即优先级）：

1. 若 `veto_passed = false` → `FAIL`（否决门独立于评分，先行）
2. 否则若 `coverage_rate < coverageThreshold` → `CONDITIONAL`（并在报告首页提示"材料缺口 X 项未补齐，得分率仅供参考"）
3. 否则若 `rate ≥ passThreshold` → `PASS`
4. 否则 → `CONDITIONAL` / `FAIL` 由 `scale_json`/系统设置中的阈值决定

> `coverageThreshold` 与 `passThreshold` 放系统设置（复用 `system_setting` / `SystemSettingsService`），默认值待用户决策（§10 Q2）。

### 6.4 否决门（独立于评分）

| 项 | 设计 |
| --- | --- |
| 定义 | `checklist_veto_gate` 随模板版本冻结（默认 7 行），不在代码里硬编码 7 项 |
| 判据 | `pass_condition_json` 两种形态：① 条款聚合 `{"items":[...], "all_verdict_in":["CONFORM"]}` ② 技术事实 `{"rule":"NO_CRITICAL_FINDING"}` |
| 求值 | 由 `effective_verdict` 与 `facts` 派生，**不参与** §6.2 的任何分子/分母 |
| 结果 | `summary.veto_passed = all(passed)`；`veto_json` 逐项 `{code, name, passed, reason, evidence[], derivedFrom}` |
| 报告 | 独立一表（§7.5 第 6 项），并在"评估结论速览"给出 `未通过门数` |
| 冲突 | 若门的判据条款处于冲突状态 → 门结果标记 `passed=false` + `reason="判据条款存在实测冲突"`（宁可判不通过，不静默通过） |

### 6.5 材料缺口清单

| 项 | 设计 |
| --- | --- |
| 集合 | `{ item | effective_verdict = NOT_ASSESSED }` |
| 汇总 | 按 `检查域 → 一级分类 → 二级分类` 分组（用 `checklist_section.path`），组内按 `sort_order` |
| 每条内容 | `item_no`、条款正文（术语替换后）、`material_request`（若为空则回落为条款正文的截断 + 提示"请补充证明材料"）、`category`、`is_key` |
| 输出 | `summary.missing_material_json` + `GET /missing-materials` + 报告独立表（客户交付场景的核心产物） |
| 语义隔离 | 清单里**只**出现"未评估"；"不符合"条款**不**进此清单（其补救路径是整改，不是补材料）——这是"缺材料≠不符合"在产物层的体现 |

### 6.6 成熟度（木桶原则）

```
维度的定级 = 该维度的 score_rate 落入 scale_json 的哪个档
maturity_level = min(所有维度的级别)          // 木桶：取最低
```

| 项 | 设计 |
| --- | --- |
| 分级维度 | 默认按 **level 0（检查域）** 各算一次；可选按 level 1。维度定义与阈值存 `checklist_template_version.scale_json`（随版本冻结，不同客户可不同） |
| 级数 | 建议 1–5 级；**具体档位与阈值待用户给定**（§10 Q3） |
| 分母为 0 的维度 | 该维度不参与木桶（避免"某域全部不适用"把整体拉到最低级），但在 `maturity_json` 中标注 `excluded: true` 与原因 |
| 报告 | 独立"成熟度"表 + "最低级由哪个域拉低"的原因列 |

### 6.7 伪代码

```text
// 入口：由 responses（含 machine_*）+ facts 计算 summary
function computeSummary(version, sections, items, responses, gates, facts):
    # ① 逐条裁定生效判定（§6.1）
    for r in responses:
        r.effective, r.conflict, r.conflictType = adjudicate(r.human, r.machine)   # 纯函数，见 §6.1 决策表
        r.score = switch r.effective:
            CONFORM -> 2
            PARTIAL -> 1
            NON_CONFORM -> 0
            else -> null            # NOT_APPLICABLE / NOT_ASSESSED：不进分母

    # ② 分子分母（§6.2）
    applicable = [r for r in responses if r.effective in {CONFORM, PARTIAL, NON_CONFORM}]
    earned     = sum(r.score for r in applicable)
    full       = 2 * len(applicable)
    rate       = full == 0 ? null : earned / full

    sectionScores = {}
    for s in sections:
        ids = itemIdsOf(s)                                   # 含子节点
        sub = [r for r in applicable if r.itemId in ids]
        subFull = 2 * len(sub)
        sectionScores[s.path] = { earned: sum(r.score for r in sub),
                                  full: subFull,
                                  rate: subFull == 0 ? null : sum(r.score)/subFull }

    # ③ 覆盖率（§6.3）
    notAssessed = [r for r in responses if r.effective == NOT_ASSESSED]
    notApplicable = [r for r in responses if r.effective == NOT_APPLICABLE]
    coverage = (len(applicable) + len(notAssessed)) == 0 ? 0
             : len(applicable) / (len(applicable) + len(notAssessed))

    # ④ 否决门（§6.4，独立）
    veto = []
    for g in gates:
        passed, reason, ev = evalGate(g.passCondition, responses, facts)
        veto.append({code: g.code, name: g.name, passed, reason, evidence: ev,
                     derivedFrom: g.passCondition.items ?? ["TECH_FACTS"]})
    vetoPassed = all(v.passed for v in veto)

    # ⑤ 材料缺口（§6.5）
    missing = groupByPath(notAssessed, key = sectionPathOf)     # 域 → 一级 → 二级

    # ⑥ 成熟度木桶（§6.6）
    maturity = {}
    for dim in scaleJson.dimensions:
        level = levelOf(sectionScores[dim.path].rate, scaleJson.thresholds)
        if sectionScores[dim.path].full == 0: maturity[dim.path] = {excluded: true}; continue
        maturity[dim.path] = {level}
    maturityLevel = min(level of non-excluded dims)              # 木桶

    # ⑦ 结论（顺序即优先级）
    conclusion = !vetoPassed                       ? FAIL
               : coverage < coverageThreshold      ? CONDITIONAL
               : rate >= passThreshold             ? PASS
               :                                    CONDITIONAL_OR_FAIL_BY_THRESHOLD

    return { earned, full, rate, coverage, sectionScores, veto, vetoPassed,
             missing, maturityLevel, maturity,
             conflictCount: count(r.conflict), waivedCount: count(r.waivedBy),
             engineVersion, payloadHash: sha256(canonicalJsonOf(上述结果)) }
```

### 6.8 落库与复现

| 项 | 设计 |
| --- | --- |
| 触发 | `submit` / `report` 前强制重算；`summary:recompute` 手动；LOCK 后仅 ADMIN |
| 存储 | `checklist_assessment_summary` 单行 upsert（`UNIQUE(assessment_id)`） |
| 复现 | `payload_hash` 覆盖"除签署栏与时间戳外"的全部输入；同一 `payload_hash` 必须产出同一份报告正文（可用脚本 `scripts/verify-checklist-report.ps1` 做回归，参照既有 `verify-topology-appendix.ps1` / `verify-license-policy.ps1` 的写法） |
| 口径变更 | 任何计分/冲突/木桶规则改动 → 必须递增 `engine_version`，并在复审记录里写明"历史作业不受影响（各自快照保留）" |

---

## 7. 报告导出

### 7.1 生成链路

```
浏览器 POST /api/checklist/assessments/{id}/report
  → ChecklistReportService 组装 context（只读 checklist_assessment_summary + responses + sections + items + evidence）
  → ScannerBusinessClient.postMap("/internal/checklist/report", {templateId:"checklist", context})   # 复用既有 fail-closed 内部凭据
  → Python: internal_checklist.py → core/report/docx_renderer 以 templates/docx/checklist_template.docx 渲染 → 返回 objectKey / base64
  → Java: 写 MinIO（或直接落 Python 返回的对象）+ INSERT report(assessment_id, name, format='docx', object_key)
  → audit CHECKLIST_REPORT_EXPORT {assessmentId, payloadHash, engineVersion, objectKey}
  → GET .../report/download 复用 ReportService.openDownload()
```

| 决策 | 选择 | 理由 |
| --- | --- | --- |
| 渲染落在哪 | Python 扫描服务（新增 `internal_checklist.py`） | Java `pom.xml` 无 docx 依赖；Python 已有 `docxtpl==0.20.2` + `python-docx==1.2.0`；且 `service/routers/` 现状**没有**独立渲染端点（报告只在 `scanner.py` 任务流水线中产出），必须新增 |
| 是否复用扫描任务流水线 | 不复用 | 检查表报告不是"扫描产物"，走任务流水线会污染 `scan_task` 语义并引入无关字段 |
| 报告登记 | 复用 `report` 表 + 新列 `assessment_id` | 一套报告登记、一套下载路径；避免第二套表与两套权限校验 |
| 报告是否随作业锁定 | 是 | `LOCKED` 后禁止再导出（除非 ADMIN 并留痕），保证"出具给客户的那一份"可追溯 |

### 7.2 模板占位符与表格填充策略

现状：`templates/docx/{default,dbll,financial}_template.docx` 采用 `{{ 占位符 }}` 风格，模板内 **0 张表**，表格由渲染器整块注入（见 `docx_renderer.py` 的 `_build_context`）。51 张表的检查表报告**不能**沿用这个形态（表格结构需要样式与分页控制），改用 **模板内建表 + docxtpl 行循环**：

| 表格类型 | 模板写法 | 说明 |
| --- | --- | --- |
| 固定结构表（封面/签署栏/评分汇总/否决门/成熟度/风险矩阵/周期符合性） | `{{ assessment.name }}` 直接填单元格 | 结构固定，占位符即可 |
| 可变长表（逐条判定表 105 行、漏洞清单摘要、证据清单、材料缺口、冲突明细、23 项二级指标） | `{%tr for r in items %}` … `{{ r.no }}` … `{%tr endfor %}` | docxtpl 的 `{%tr %}` 控制整行复制与删除；表头一行保留，数据行一行模板 |
| 超长表（逐条判定表） | 在模板中把表头设为重复标题行（`w:tblHeader`） | 跨页可读 |
| 条件段落（如"是否存在冲突"提示块） | `{%p if conflictCount > 0 %} … {%p endif %}` | 段落级控制 |

**关键约束（写进模板交付说明）**

1. 模板内**不得**出现任何真实机构名或人名（含示例占位如"张三"）；一律 `{{ }}`。
2. 术语替换后的文本入报告；如需附原文，用附录表（`{{ r.contentRaw }}`），由 `withRaw` 开关控制。
3. 表格行列数由 Jinja 循环决定，模板中的"数据行"必须恰好 1 行——超过 1 行会出现重复数据。
4. 模板文件纳入版本管理（`templates/docx/checklist_template.docx`），并记录 sha256；模板变更视同口径变更（`engine_version` 或 `template_hash` 需变更留痕）。

### 7.3 签署栏参数化（硬要求）

| 项 | 设计 |
| --- | --- |
| 数据来源 | `checklist_assessment.signer_json`，由 `POST /report` 的 `signerJson` 覆盖式写入（为空则沿用上次值）；**不读任何环境变量、不读模板默认值** |
| 字段 | `preparedBy / reviewedBy / approvedBy / clientConfirmedBy`（各行含 `name`、`org`、`title?`、`date?`），以及 `assessorOrg`（被评估方单位） |
| 校验 | `report` 生成前校验 4 个必填（缺失返回 422 并指出缺失项）；`org` 允许空 |
| 模板 | 单元格仅写 `{{ signers.preparedBy.name }}` 之类占位符 |
| 审计 | 签署栏变更写审计（`CHECKLIST_REPORT_EXPORT` 的 `detail.signers` 记录本次使用的签署人）——"谁以什么身份出具"必须可追 |
| LOCKED 后 | 修改签署栏需 ADMIN + 重新导出（生成新 `report` 行与对象，不覆盖旧对象，保留历史版本） |

### 7.4 导出留痕与"证据中心"收口

| 项 | 设计 |
| --- | --- |
| `report` 行 | `business_task_id = "checklist_" + assessmentId`（该列 NOT NULL，无唯一约束，`idx_report_business_task` 可查）；`scan_task_id = NULL`；`format='docx'`；`object_key UNIQUE` |
| MinIO 键 | `checklist-reports/{tenantId}/{assessmentId}/{yyyyMMddHHmmss}.docx`（沿用既有 `uploads/…`、`results/…` 的命名风格） |
| 作业回指 | `checklist_assessment.report_object_key` 存最近一次；历史版本靠 `report` 行保留 |
| 证据中心 | 现状 `EvidenceService.summary()` 与 `reportsOf()` 都通过 `report JOIN scan_task` 归集（`EvidenceService.java`），`scan_task_id IS NULL` 的检查表报告**会被漏掉** → 小改：`reportsOf`/`summary` 增加 `LEFT JOIN` + 按 `report.assessment_id` 归属作业的 UNION 分支（P1；P0 可先只在检查表页面下载） |
| 回归验证 | 新增 `scripts/verify-checklist-report.ps1`：给定作业 id → 重算 summary → 断言 `payload_hash` 不变；导出两次 → 断言正文（除签署栏/时间戳）一致 |

### 7.5 51 张表 → 数据源映射（按需求列出的章节）

| 报告章节/表 | 数据来源 |
| --- | --- |
| 封面与签署栏 | `checklist_assessment`（name/assessorOrg/project）+ `signer_json` |
| 评估结论速览 | `summary`（conclusion / score_rate / coverage_rate / veto_passed / maturity_level / conflict_count） |
| 逐条判定表 | `checklist_item` + `checklist_response`（生效判定 + 人工判定 + 机器判定 + 冲突标记 + 情况说明 + 应答人/时间） |
| 评分汇总 | `summary.section_scores_json`（域/一级分类两级） |
| 第五章 开源组件安全评价 23 项二级指标 | 由 `checklist_item` 中 `category=TECHNICAL` 或特定一级分类的条款派生的**子集视图**（映射关系需用户确认，§10 Q1） |
| 否决门 | `summary.veto_json`（7 项逐项 + 判据条款 id） |
| 漏洞清单摘要 | `finding`（按 severity 计数 + 明细取前 N）+ `summary` |
| 风险矩阵 | `finding.severity × status/vex_status` 交叉计数 |
| 周期符合性 | 作业时间线（`audit_log` 的 `CHECKLIST_*` 事件）+ `scan_task.created_at` |
| 成熟度 | `summary.maturity_json`（含"最低级由哪个域拉低"） |
| 风险与处置 | `finding_review` / `finding_retest` / `finding.vex_*` + 整改草稿（`RemediationDraftService`，若已用） |
| 附录证据清单 | `checklist_evidence`（平台引用 → 可点击 URL；附件 → 文件名 + MinIO 键）+ 可选 ZIP 一并交付（复用 `EvidenceService` 的 ZIP 思路） |

---

## 8. 前端交互

### 8.1 页面结构

| 页面 | 关键区块 |
| --- | --- |
| `AssessmentCenter.jsx` | 作业表格（项目/模板版本/被评估方/进度环/状态 Chip/冲突数）、筛选（项目、状态、有冲突）、`新建作业` 抽屉（选项目 → 选 RELEASED 模板版本 → 绑扫描任务） |
| `AssessmentDetail.jsx`（Tabs） | **概览**：结论/得分率/覆盖率/否决门 7 项灯/成熟度/冲突数 + 快捷动作（回填、重算、导出）。**逐条填写**：左分组树 + 右条款卡片（虚拟滚动）+ 顶部进度与筛选。**冲突**：按 `conflict_type` 分组，可提交豁免。**材料缺口**：按域/一级/二级折叠，可一键导出清单。**报告**：签署栏表单 + 预览 + 导出/下载历史 |
| `ChecklistTemplateCenter.jsx` | 模板列表 + 导入向导弹窗（步骤条：上传 → 解析预览（条款树 + 术语替换命中高亮 + 校验告警）→ 确认入库） |
| `ChecklistTemplateDetail.jsx` | 版本列表、条款只读树、术语替换表编辑、"材料要求"批量补充、发布（填 `scale_json` + 7 项否决门） |

### 8.2 填写流（逐条填写 Tab）

```
左：分组树（域 → 一级 → 二级）
    ├ 每节点显示 已评估/总数 与 冲突数徽标
    └ 点击滚动定位到该分组首条
右：条款列表（虚拟滚动；105 条量级）
    ├ 条款头：编号 + 【K】徽标 + 类别 Chip（管理/技术/数据） + 机器判定徽标
    ├ 判定控件：SegmentedControl[未评估|符合|部分符合|不符合|不适用]
    ├ 情况说明：多行输入（失焦/防抖 800ms 自动保存）
    ├ 证据：`引用平台对象`（选择器：风险/扫描/SBOM/许可证/图形 + 具体 id）+ `上传附件` + 备注
    └ 冲突横幅（若有）：红色提示 + 机器证据展开 + "提交豁免"（ADMIN）
顶：进度条（已评估 X/105，适用条款得分率 Y%）+ 筛选[全部|未评估|有冲突|关键项|不符合] + 批量操作
    └ 批量：置"不适用"、置"未评估"、批量指定应答人 → responses:batch
```

| 交互决策 | 依据 |
| --- | --- |
| 自动保存用单条 PUT（非全量提交） | 105 条 × 全量提交会产生无谓写放大与覆盖风险；单条 upsert 天然幂等（`UNIQUE(assessment_id,item_id)`） |
| 冲突一律"就地可见" | 客户用例是人填"符合"但实测相反，必须当场看见，而不是导出报告才发现 |
| 机器判定徽标可点开证据 | 需求："自动判定要能区分机器判定与人工确认，并给出可点击的证据引用" |
| 分组树显示进度 | 需求："要有分组导航、进度、批量操作、只读回看" |
| LOCKED 时整页只读 + "只读回看"水印 | 需求"只读回看" |

### 8.3 状态机

```
DRAFT ──填写/绑定扫描──► IN_PROGRESS ──submit──► SUBMITTED ──review(ADMIN)──► REVIEWED ──lock(ADMIN)──► LOCKED
   ▲                          ▲                                                                    │
   └──────────────────────────┴──────────── reopen(ADMIN，必须填理由) ────────────────────────────────┘
                                                                                        LOCKED ──archive──► ARCHIVED
```

| 状态 | 可写内容 | 谁能转入 | 报告 |
| --- | --- | --- | --- |
| DRAFT | 作业头、绑定扫描、应答 | USER | 不可导出 |
| IN_PROGRESS | 应答、证据、自动回填、重算 | USER | 可导出（标注"草稿"） |
| SUBMITTED | 只读（除 ADMIN 打回） | USER | 可导出 |
| REVIEWED | 只读；ADMIN 可写复核意见 | ADMIN | 可导出 |
| LOCKED | 全部只读；签署栏仅 ADMIN 改（改后重新导出并留痕） | ADMIN | **正式版导出** |
| ARCHIVED | 只读 | ADMIN | 只可下载历史 |

前端实现：`App.jsx` 一样的 `lazyPage()` 懒加载 + 后端返回 `availableActions[]` 驱动按钮禁用（**权限判定不放在前端**，前端只做展示）。

### 8.4 进度与冲突提示规则

| 指标 | 展示 |
| --- | --- |
| 进度 | `已评估 / (已评估 + 未评估)`，**不把"不适用"算进分母**（与计分口径一致，避免两处口径不一致） |
| 得分率 | 仅在"全部已评估"或"用户主动展开"时显示，并**必须**同时显示覆盖率；覆盖率 < 阈值时加"仅供参考"角标 |
| 冲突 | 红色计数 + 冲突类型说明（实测更严 / 人工更严 / 不适用争议）+ 一键跳转冲突 Tab |
| 材料缺口 | 灰色计数，与冲突计数分开（视觉上不能混，语义不同） |

---

## 9. 分期实施计划

### 9.1 分期总览

| 期 | 目标 | 交付 | 预估 |
| --- | --- | --- | --- |
| **MVP（P0）** | 端到端跑通一张真实检查表 | V12 + 回滚；模板导入（docx → 条款，含术语替换预览与入库）；作业创建 + 绑定扫描；逐条填写（分组导航/进度/批量/自动保存）；**3 条**自动规则（R1/R2/R3）+ 冲突检测与呈现；计分 + 覆盖率 + 材料缺口；docx 报告导出（签署栏参数化）；审计；4 个前端页面 | 2–3 周 |
| **P1（完整）** | 补齐口径与治理 | 自动规则补齐到 12 条 + R0 红线单测；否决门 7 项可配置；成熟度木桶；证据引用选择器 + 附件上传；复核/锁定/重开状态机；冲突豁免；报告模板全部 51 表；证据中心收口（`EvidenceService` UNION 分支）；`verify-checklist-report.ps1` 回归脚本；修正 `compliance` baseline id 不一致 | 2 周 |
| **P2（增强）** | 可扩展与规模化 | xlsx 导入（openpyxl，见 §10 Q7）；模板版本 diff 与条款变更影响提示；多术语档案；报告多模板；批量跨作业；权限细化（评估人/被评估方角色，§10 Q9）；性能与并发压测（多作业 × 105 条 × 并发导出） | 2 周 |

### 9.2 每期可验证的验收点

**P0 验收（必须逐条可复现）**

1. 用 `供应链安全检查表.docx` 导入 → 条款数 **105**，分组树层级正确（域/一级/二级），`item_no` 唯一稳定；
2. 术语替换：`中国民用航空管理局`→`行业主管部门` 等命中在预览页高亮显示，入库后 `content` 为替换后文本、`content_raw` 保留原文；
3. 同一 checksum 重复导入不产生新版本（幂等）；
4. 对任一已有项目建作业 + 绑定 1 次含中危以上漏洞的扫描 → 点"自动回填" → R2 条款的 `machine_verdict=NON_CONFORM`，证据里能看到中危以上计数与跳转链接；
5. 手工把该条款填"符合" → 接口返回 `effectiveVerdict=NON_CONFORM`、`conflictFlag=1`、`conflictType=MACHINE_STRICTER`；
6. 把某条款置"未评估" → `summary` 的 `earned/full` 不变（不进分母），`missing_materials` 中**出现**该条款；把它改"不符合" → `earned/full` 变化（进分母），且**不**出现在缺口清单；
7. 导出 docx：签署栏内容来自传入参数（换一组人重新导出，输出随之变化）；报告内"逐条判定表"含 105 行且冲突条款有标记；`report` 表出现 1 行（`assessment_id` 正确、`object_key` 唯一）；`audit_log` 出现 `CHECKLIST_REPORT_EXPORT` 且 `detail.payload_hash` 有值；
8. 回滚脚本在测试库执行后，12 张新表与 `report.assessment_id` 干净移除，既有功能（扫描/报告/证据）不受影响；
9. 越权测试：A 租户用户访问 B 租户作业 id → 404（而非 403，不泄露存在性）；非 ADMIN 调 `release`/`lock` → 403。

**P1 验收**

1. R0 条款（制度类）自动回填后 `machine_verdict` 恒为 NULL（单测 + 端到端各一次）；
2. 7 项否决门全部可由数据驱动配置；任一门不通过 → `conclusion=FAIL`，且得分率照常计算（互不影响）；
3. 成熟度：人为把某一检查域得分率压到最低档 → 整体级别等于该域级别（木桶）；
4. `LOCKED` 作业尝试写应答 → 403；`reopen` 必须带 `reason`，审计可见；
5. `payload_hash` 复现：同一作业导出两次，正文一致（除签署栏/时间戳）；
6. 证据包 ZIP 中包含检查表报告（`EvidenceService` 收口生效）。

**P2 验收**

1. xlsx 版本检查表导入通过，条款数与 docx 版一致（同一张表两种格式交叉校验）；
2. 版本 diff 能列出"新增/删除/修改"的条款号与文本差异；
3. 150 条 × 20 作业的数据量下，工作台首屏 < 2s、保存 RTT < 300ms（本地基线）；

---

## 10. 风险与开放问题

### 10.1 风险登记册

| # | 风险 | 影响 | 缓解 |
| --- | --- | --- | --- |
| 1 | 51 张表模板 / 【K】标记 / 7 项否决门 / 23 项二级指标**无权威来源文件**（已核查工作区 20 个 docx，均无相关字样） | P0 无法冻结报告结构，返工风险高 | 先拿到模板原件再开工报告部分；P0 先做"数据侧"，报告骨架待输入（§10.2 Q1） |
| 2 | "未评估不进分母" 被误用为剔除难答条款 | 得分率虚高，报告失真 | 强制输出 `coverage_rate` + 结论前置覆盖率判断 + 报告首页提示（§6.3） |
| 3 | "不适用"判定权不清 | 直接改变分母，等同自我豁免 | 在 `NOT_APPLICABLE` + 有实测事实时强制标冲突；审计记录每次不适用判定；建议 P1 增加"不适用需复核"（§10.2 Q4） |
| 4 | 计分口径三处实现（引擎、报告模板公式、前端展示）不一致 | 客户质疑数字 | 单一来源：引擎落库快照，报告与前端**只读快照**，禁止各自重算；`engine_version` + `payload_hash` |
| 5 | 逐条判定表 105 行 × 多作业 → docx 渲染慢/内存高 | 导出超时 | docxtpl 行循环 + 流式写；导出走异步（可放扫描服务的任务队列）；压测 P2 |
| 6 | `checklist_template_version` 被作业引用后仍被误改 | 历史评估口径漂移 | `locked_at` + 服务层全写路径校验 + 单测；DB 侧不引入触发器（保持简单） |
| 7 | 证据附件散落 MinIO，无生命周期管理 | 存储膨胀、回滚丢件 | 对象键带 `${tenantId}/${assessmentId}` 便于归档与清理；`checklist_evidence.checksum` 支持去重；回滚脚本显式警告"附件不可重建" |
| 8 | 复用 `compliance` 只读接口时踩 baseline id 不一致（`checker.py` 默认 `dbll` vs JSON `dbll_v2`） | 合规参考结果为空，误解为"无风险" | 本模块不依赖该接口；若展示则显式标注来源与基线 id；P1 单独修复 |
| 9 | 现有角色只有 ADMIN/USER，缺少"评估人 / 被评估方"区分 | 被评估方能看到全部内部信息 | P0 用 ADMIN/USER；P2 引入 `ASSESSOR`/`CLIENT_REVIEWER` 角色（涉及 `AdminGuard` 与 `AuthInterceptor.ADMIN_ENDPOINTS` 改造，需评估兼容性）（§10.2 Q9） |
| 10 | 术语替换过度替换导致条款语义变化 | 检查表失真 | 替换**只**影响 `content`（展示/报告），保留 `content_raw`；导入预览必须人工确认命中清单；替换规则变更不追溯已发布版本 |
| 11 | 冲突豁免被滥用（"全部豁免"） | "以实测为准"落空 | 豁免只由 ADMIN 执行、必须填理由、报告里与生效判定并列展示、豁免计数进速览页；可选限制"豁免率 > X% 不得通过"（§10.2 Q5） |
| 12 | 离线部署环境缺少 `openpyxl` | xlsx 导入不可用 | 该依赖纯 Python、无二进制、可随离线包一起分发；或先只支持 docx（样例即 docx）（§10.2 Q7） |
| 13 | **平台对扫描服务新增两个运行时依赖**（口径合算 / 文档渲染）；扫描服务不可用时这两类操作不可用 | 平台功能降级（不是数据丢失） | 已按 §D.9 决策接受；缓解：① `summary` 优先读落库快照，不可用时**只读快照并显式标注 `live=false`**，不静默给旧值；② 导出是显式交互，失败即报错，不产半成品；③ 内部调用设短超时 + 重试一次，不挂死请求线程 |
| 14 | 口径只留在 Python，Java 只做编排 → 以后有人“顺手在 Java 里再算一遍” | 重新引入双实现漂移 | 接口层不提供任何重算分支；`engine_version` + `payload_hash` 落库；§D.9 的“边界清单”作为 review 检查项 |
| 15 | 物化路径分隔符与节点名冲突（真实检查表里真有「总体方针/策略」） | 分组树父子关系错乱、条款落不到分组上 | 路径片段转义（`%`→`%25`、`/`→`%2F`），`name` 存原名、`path` 存编码；`test_分组树_分类名含斜杠时不破坏父子关系` 守门（该 bug 由真实数据验证逮到，合成 fixture 没拓到） |
| 16 | `checklist_section` 自引用外键未声明 `ON DELETE` → 删已导入条款的模板报 1451（**V13 已修**） | 模板删不掉，只能手工按子→父顺序清 | V13 把 `fk_section_parent` 改为 `ON DELETE CASCADE`（附回滚）；因果已验证：同一句 DELETE，V13 下成功、回滚后回 1451。注：回滚会恢复该缺陷 |

### 10.2 需要用户决策的开放问题

| # | 问题 | 为什么必须由用户拍板 | 建议默认 |
| --- | --- | --- | --- |
| **Q1** | **51 张表报告模板的原件（docx）与【K】关键项标记、7 项否决门、23 项二级指标的权威定义在哪？** | 这是报告结构与口径的事实源，文档里查不到；缺它 P0 无法完成报告部分 | 先提供 docx 模板 + 一份"表 → 数据来源"的映射说明 |
| **Q2** | 结论阈值：`coverage_threshold`（覆盖率低于多少只给 CONDITIONAL）与 `pass_threshold`（得分率多少算 PASS）分别是多少？ | 决定最终"通过/不通过"的判定，属客户口径 | 建议 `coverage ≥ 0.9`、`rate ≥ 0.85` |
| **Q3** | 成熟度分级：按**检查域**还是**子模块**作为木桶维度？1–5 级各档的得分率阈值？ | 木桶取最低级，维度选错会系统性拉低/抬高结论 | 建议按检查域；阈值 `≥0.9→5, ≥0.8→4, ≥0.7→3, ≥0.6→2, else 1` |
| **Q4** | 谁有权把条款判为"不适用"？是否需要 ADMIN 复核才能生效？ | 直接影响分母，是"少填多得"的第二个入口 | 建议：判定可随时改，但 `SUBMITTED` 时由 ADMIN 复核不适用清单 |
| **Q5** | 冲突豁免的边界：是否允许豁免？是否需要限制豁免比例？ | "以实测为准"是硬要求，豁免是唯一出口，尺度需业务确认 | 建议允许 ADMIN 豁免 + 报告并列展示 + 豁免率 > 20% 不得 PASS |
| **Q6** | 报告导出的服务归属：接受"继续放在 Python 扫描服务渲染"吗？还是要求 Java 侧自渲染（需引入 Apache POI，约 +9MB）？ | 影响依赖与部署形态 | 建议复用 Python（现有流水线与依赖） |
| **Q7** | 检查表导入是否必须支持 **xlsx**？ | 决定是否新增 `openpyxl` 依赖（纯 Python，约 1.5MB） | 建议 P2 支持；样例是 docx，P0 先做 docx |
| **Q8** | 材料缺口清单是否需要"逐条材料要求"文本？模板当前**没有**这一列 | 决定是否要在导入时补一列或让评估人逐条填写（105 条的手工成本） | 建议模板加"材料要求"列；缺失时回落为条款正文 |
| **Q9** | 是否需要新增"评估人 / 被评估方"角色？被评估方能否登录填写？ | 涉及 `sys_role` 与鉴权改造，且影响数据可见范围 | 建议 P2 引入，P0 先单人填写 |
| **Q10** | 同一作业绑定多次扫描时，条款的技术事实取哪一次？ | 影响冲突判定与报告一致性 | 建议取"最近一次成功扫描"，并在证据里注明 `scan_task_id` |
| **Q11** | 报告中冲突条款的措辞（"实测为准"的表述）由谁定？ | 涉及对客户/供应商的定性表述，需业务与法务确认 | 建议中性表述："实测结论为不符合，人工判定为符合，二者冲突，以实测为准，已提请复核" |
| **Q12** | 检查表条款编号（`item_no`）是否需要与客户既有编号一致？样例**无原生编号**，当前设计由导入器生成 | 报告需与客户台账对齐 | 建议：模板若有编号列则沿用，否则生成 `域序号-一级序号-条款序号` |

### 10.3 尚待核实的技术事实（不阻塞设计，开工前确认）

| # | 待核实 | 影响 |
| --- | --- | --- |
| 1 | `finding.severity` 的实际取值域（代码里出现 `critical/high/medium/low`，但 `scan_task` 入库路径需确认是否有中文值） | 影响 R1/R2 的 SQL 与阈值 |
| 2 | `finding` 中是否真有 `MALICIOUS`/`SECRET`/`LIFECYCLE` 前缀的 `rule_id`（R7/R8/R11 依赖） | 无则降级为"不预填" |
| 3 | `license/licensePolicyService.evaluate` 在同进程调用是否需要 ADMIN（该服务部分方法走 `AdminGuard.requireAdmin()`，`evaluate` 走 `TenantScope`） | 影响自动回填是否需改用内部方法 |
| 4 | 扫描回调 `ScannerCallbackController` 的完成钩子位置 | 影响"扫描完成后自动回填"的触发点 |
| 5 | `application.yml` 中 multipart 大小上限与 `BinaryService.maxSizeBytes` 的取值 | 影响附件上传限制与错误提示 |

---

## 附录 A：样例检查表结构取证（用于导入器与映射）

对 `供应链安全检查表.docx` 的 `word/document.xml` 解析结果（**106 个 `w:tr` = 表头 1 + 数据 105**，与需求一致）：

| 列（表头 R1） | 取值特征 | 导入器处理 |
| --- | --- | --- |
| 检查域 | `安全管理` / `供应关系管理` / `供应活动管理` … | → `checklist_section(level=0)` |
| 一级分类 | `供应链安全制度` / `供应关系管理制度` / `供应活动管理制度` / `知识产权管理制度` / `供应链安全风险管理` / `供应链安全事件管理` / `供应链参与人员管理` / `采购管理要求` / `交付管理要求` / `运营管理要求` … | → `checklist_section(level=1)` |
| 二级分类 | `主体管理责任` / `部门协调配合` / `总体方针/策略` / `供应链厂商评估和选择` …；**部分行为 `/`** | → `checklist_section(level=2)`；`/` 视为空，条款直接挂 level 1 |
| 检查内容 | 完整条文文本（含 `中国民用航空管理局`、`税务机关`、`税务系统` 等行业词） | → `checklist_item.content_raw` + 术语替换后 `content` |
| 检查类别 | `管理` / `技术`（需求另含 `数据`） | → `category` 枚举 |
| 情况说明 | **实际为空**（样例 105 行均未填写） | 设计为**评估时人工填写**字段；模板该列仅占位 |
| 检查结果 | 逐行固定文本 `□符合 □部分符合 □不符合 □不适用` | **不作为数据导入**；仅用于生成填写界面的选项集合（与 `verdict` 枚举一一对应） |

> 由"检查结果列是空白勾选框"这一事实可推出两条设计决定：① 模板导入**不需要**解析判定列；② 判定枚举的权威定义（符合/部分符合/不符合/不适用）已在检查表中固定，平台只需增加第五个值 `未评估` 用于表达"材料未提供"。

---

## 附录 B：报告模板待修正清单（实测）

> **本节来源与性质**：不是设计推演，而是**实测**。模板原件为用户上传的 51 表 docx（`.qax-fabric/runtime-host/input-attachments/77b19ec4-6e67-411e-8622-633e16a1b263/input-b7f5eff8aebe46ceb427f8eab2faf1b8/docx`），本节结论来自用它连续生成 **5 版报告**（OpenSCA 平台自评 v1.1 / v1.2 / v1.3、ft-01 项目 v1.0 / v1.1）时逐个暴露的问题。生成器为 `fill_report_v13.py` 与 `fill_report_ft01.py`。
>
> **与本文档其余章节的关系**：本节**不改动** §1–§10 的任何设计结论；但 A、B 两类会直接决定 §7.2「模板占位符与表格填充策略」与 `ChecklistReportService` 的实现方式（是"稳定定位"还是"序号硬编码"），建议在冻结 P0 前先把 A、B 拍完。

### B.1 结构性问题（会导致生成器脆弱，随模板微调即失效）

| # | 现象（实测） | 影响 | 建议 | 优先级 |
| --- | --- | --- | --- | --- |
| A1 | 生成器按 `tables[i]` **序号**定位表格，约 40 个表位全部硬编码（例：表34 风险矩阵 = `tables[34]`、表31 否决门 = `tables[31]`） | 模板中插入/删除/移动任一表格，其后所有表位全部错位，且**不会报错**，只会把数据写到错误的表里 | 给每张表加**稳定标识**：表格题注编号（"表31"）或表首单元格固定编码；生成器改为按标识查找 | **P0** |
| A2 | 14 条子模块小计是**正文段落**而非表格，且文本中的 `____` 需逐条替换：P75(A1) P77(A2) P79(A3) P81(A4) P88(B1) P90(B2) P92(B3) P94(B4) P96(B5) P103(C1) P105(C2) P107(C3) P109(C4) P111(C5) | 只能按段落序号定位；模板调整段落顺序即全部写错 | 小计改为**结构化字段**（或表格行），并纳入 A1 的标识方案 | **P0** |
| A3 | A/B/C 三段「主要优势 / 主要不足」文字**完全相同**（P84/85、P99/100、P114/115），无法按文本前缀区分模块 | 只能按段落序号写入，无法用"前缀匹配"这类稳健方式 | 三段增加模块前缀（如"A 模块主要优势："）或改为表格 | P1 |
| A4 | 表31 第 8 行「综合判定」是**合并单元格**（该行只有 2 个可见单元格，其余行 4 个） | 按列下标写入会错位，需特判 | 统一为 4 列不合并，或用标识+列名定位 | P1 |
| A5 | 结论文本均为正文 `____` 占位：P138(周期符合率)、P143(整体成熟度等级)、P159(改进优先级建议)、P156/157/158(10.1 三档勾选)、T0 r1(评分+`□优秀/□合格/□不合格`)、T30 各行 `____%` | 只能按前缀匹配段落；勾选状态无法表达"不适用/不出具结论" | 结论区改为结构化字段表；勾选项支持"不适用"第三态 | **P0** |
| A6 | 3.1 判定口径是正文段落（P68"本章依据"、P69"权重规则"），无占位符 | 口径变更需靠文本前缀替换，易漏改 | 口径文本模板化（`{{口径说明}}`），随模板版本走 | P2 |

### B.2 表容量不足（当前靠脚本复制行，模板未声明）

| 表 | 用途 | 模板现有数据行 | 实测需要 | 差额 |
| --- | --- | --- | --- | --- |
| T3 | 软件产品/系统清单 | 2 | ≥3（多产品/多系统） | +1 |
| T32 | 漏洞清单摘要 | 2 | 摘要口径下 ≥20（本次列全部 Critical） | +18 |
| T34 | 风险矩阵 | 2 | 6–8 | +4~6 |
| T41 | 主要风险发现 | 3 | 4–5 | +1~2 |
| T42 | 风险处置建议 | 3 | 与 T41 同数 | +1~2 |
| T47 | 附录 A 证据清单 | **1** | 8–26（本次 26） | +25 |

> 建议：模板明确"**数据行由生成器动态扩行**，模板仅定义表头与首行样式"，并在表内加一行说明文字。否则每换一次检查表/项目规模都要手工改模板。

### B.3 结构性问题（续）：**逐条判定表行数会随检查表版本变化**

这是"检查表驱动"带来的新问题，模板当前是**按 GB/T 条款数固化**的：

| 模块 | 模板现有条款行 | 本版检查表口径需要 | 差额 |
| --- | --- | --- | --- |
| A1 机构管理 | 3 | 4 | +1 |
| A2 制度管理 | 5 | 13 | +8 |
| A3 人员管理 | 5 | 5 | 0 |
| A4 知识产权管理 | 2 | 4 | +2 |
| B1 基本流程 | 3 | 15 | +12 |
| B2 软件开发 | 12 | 7 | **−5** |
| B3 软件交付 | 12 | 9 | **−3** |
| B4 软件运维 | 8 | 26 | +18 |
| B5 软件废止 | 3 | 2 | **−1** |
| C1 开发环境 | 5 | 12 | +7 |
| C2 开源组件 | 7 | 2 | **−5** |
| C3 源代码 | 3 | 1 | **−2** |
| C4 软件制品 | 4 | 4 | 0 |
| C5 配套文档 | 4 | 1 | **−3** |
| **合计** | **76** | **105** | **+29** |

**关键结论**：既有**增行**也有**减行**。因此生成器必须同时支持"扩行"与"删行"（实测 v1.3/ft-01 生成器已实现 `set_rows()` 双向调整），模板侧需要接受这一点，否则换一张检查表（105 → 其他条数）就得重做模板。

### B.4 口径冲突（诚实填写时"填不下去"）

| # | 冲突 | 实测处理（临时） | 建议 |
| --- | --- | --- | --- |
| C1 | T0 r1 只有 `□优秀 □合格 □不合格`，但当 A 模块整体未评估时不应出具等级结论 | 写入"□优秀 □合格 □不合格（A 模块缺材料，本报告不出具等级结论）" | 增加"不予评级"第三态 |
| C2 | T30「一级指标得分率 `____%`」遇上"存在未采集项，不予计算" | 把文字塞进 `%` 单元格 | 允许该列填"不予计算 + 原因" |
| C3 | T29 阈值列写 `≥ 80%` / `≥ 60%`，但**未定义分母**（代码行数？组件数？文件数？） | 标注"部分可判"，未给数 | 必须补评分规则（见 §10 Q1；这是全表唯一**没有事实源**的部分） |
| C4 | T29「得分」列未定口径（分值？等级？） | 写"符合 / 部分 / —" | 与 C3 一并定义 |
| C5 | T31 否决门 7 项的「检查项」文本**写死在模板里** | 只能用模板原文 | 改为数据驱动（§9.1 P1 已列） |
| C6 | 附录 C 参考标准表列了 7 项（含 GB/T 39204、ISO/IEC 5962、NIST SP 800-161），但第三章实际引用的是 GB/T 43698—2024 / GB/T 36637—2018 / 能力评估规范 / 本检查表 | 未对齐，未改动模板 | 二者对齐；未真正引用的标准不应列入 |

### B.5 缺失内容

| # | 缺什么 | 影响 | 建议 |
| --- | --- | --- | --- |
| D1 | 无「报告版本 / 修订记录」页 | 本会话已产出 5 个版本（v1.1→v1.3、ft-01 v1.0→v1.1），版本间差异无法在报告内追溯 | 增加修订记录表（版本号/日期/修订人/修订说明） |
| D2 | 签署栏固定 4 行（报告编制人/审核人/批准人/被评估方确认） | 客户可能不需要"被评估方确认"，或需要追加"复核人/技术负责人" | 角色行可配置（与 §7.3 签署栏参数化配合） |
| D3 | 第五章 23 项二级指标**只有名称，没有评分规则** | 无法自动计算该章得分（当前 5 版报告一律写"不予计算"） | 与 C3/C4 一并定义；否则第五章永远只能是定性描述 |
| D4 | 表34 无「隐患编号」列，与 T41/T42 的 R-01…无法对应 | 矩阵项与风险条目只能靠文字对齐 | 加编号列，或在备注列写编号 |

### B.6 修正后必须保住的"坐标"（改动模板时的回归基线）

以下位置是当前生成器**唯一**的定位依据，修模板时若有变动，需同步更新生成器并跑回归：

| 类别 | 具体位置（模板段落/表格序号） |
| --- | --- |
| 封面字段 7 行 | P20–P26（报告编号/评估对象/评估主体/评估方/密级/版本/评估日期） |
| 1.1 / 1.3 | P43（评估依据）、P50（软件产品清单引导句）、P51（评估覆盖环节） |
| 3.1 口径 | P68（本章依据）、P69（权重规则） |
| 子模块小计 14 条 | P75/77/79/81/88/90/92/94/96/103/105/107/109/111 |
| 模块评语 6 条 | P84/85、P99/100、P114/115 |
| 周期与成熟度结论 | P138（周期符合率）、P143（整体成熟度等级） |
| 10.1 结论与勾选 | P156/157/158（达标/基本达标/不达标）、P159（改进优先级建议） |
| 逐条判定表 14 张 | T10–T13（A）、T15–T19（B）、T21–T25（C） |
| 小计与汇总表 | T14、T20、T26、T27、T28 |
| 第五章 | T29、T30、T31、T32 |
| 第六~九章 | T34、T36、T37、T38、T39、T41、T42、T45、T46 |
| 附录 | T47（证据清单）、T1（签署栏） |

### B.7 修正后的回归方法（现成可用）

模板改完后，用现有资产即可验证映射是否还正确，**不需要重新开发**：

1. 用 `fill_report_v13.py`（自评口径，105/105 可判）与 `fill_report_ft01.py`（客户口径，含"未评估"）各重生成一版；
2. 用 `verify_report.py` 把成品 dump 成"段落 + 表格"文本，与现有 v1.3 / ft-01 v1.1 的 dump 做 diff；
3. 检查清单（逐条可脚本化）：
   - 逐条判定表条款行数 = **105**；
   - 全文无残留 `____` 占位符（实测 v1.3 / ft-01 v1.1 均为 0）；
   - 表31 第 8 行「综合判定」有值，且未通过项数与逐项结果自洽；
   - 签署栏随 `report-params.json` 变化而变化，缺省时留空；
   - 10.1 三档勾选**有且仅有一个** `■`；
   - 子模块小计、模块合计、T27 汇总、T0 速览四处得分率**互相一致**（实测踩过一次：修改 A 模块判定后漏改 T28 象限结论）。
4. 越权/权限类回归不在本清单范围（见 §9.2 P0 验收第 9 条）。

### B.8 对设计的映射（需要落到实现里的三条）

| 本附录项 | 落到设计的哪一处 | 处理方式 |
| --- | --- | --- |
| A1 / A2 / A5（标识与结构化） | §7.2 模板占位符与表格填充策略 | 若模板加稳定标识 → 生成器按标识定位；若不加 → 必须在模板版本表里登记"表格序号快照"，换模板即需重跑回归（B.7） |
| B.2 / B.3（行数动态） | §2.1 `ChecklistReportService`、§7.2 | 明确"数据行一律由生成器动态增删"，模板只提供表头与首行样式 |
| C3 / C4 / D3（第五章评分规则缺失） | §10.2 Q1；§6 合成引擎的输入 | 第五章不入自动评分（现状），或补规则后并入；**在规则补齐前，报告第五章只能定性** |

---

## 附录 C：报告模板修正要求（建议稿）

> **性质**：建议稿，**待评审**。本节承接附录 B（缺陷实测清单），把 B 里的问题收敛成**可勾选的修正要求 + 可直接采纳的默认值**；仍不改动 §1–§10 的设计结论，也不改动任何代码。
>
> **模板原件**：用户上传的 51 表 docx（`.qax-fabric/runtime-host/input-attachments/77b19ec4-6e67-411e-8622-633e16a1b263/input-b7f5eff8aebe46ceb427f8eab2faf1b8/docx`）。

### C.0 一个改变建议前提的探测结果

对模板 `word/document.xml` 直接取证（非目测）：

| 探测项 | 结果 | 含义 |
| --- | --- | --- |
| 文档内"表N"字样 | **0 处** | 附录 B 与我此前使用的"表31""表47"等编号**是位置序号，不是模板内的真实编号**；模板没有任何表级标识 |
| `w:bookmarkStart` | **64 个**，命名规范且语义化 | 模板**已有锚点体系雏形**：`评估结论速览`、`a1-机构管理8.1.1`、`b3-软件交付8.2.3`、`组件否决门检查结果`、`整改优先级建议`、`附录-c-参考标准` … |
| `w:sdt`（内容控件） | 0 | 不能用内容控件做字段锚点 |
| `w:instrText` / `w:fldSimple`（域代码） | 0 / 0 | 无自动目录、无交叉引用域，书签纯作导航 |
| `w:tblCaption` / `w:tblDescription` | 0 / 0 | 表格无题注属性 |
| 「修订记录」页 | 不存在 | 对应附录 B 的 D1 |

**结论**：锚点体系**不是从零开始**——已有 64 个统一命名的语义书签，但只到"章节 / 子模块"层级，没到"表格 / 字段"层级。因此修正要求应当是**把已确立的命名约定向下延伸一层**，而不是另起一套编号。

### C.1 核心建议（一条，其余均为其推论）

**建议 1（C-1）：把报告模板从"表单式"改造成 docxtpl 模板式** —— 待填位置一律使用 `{{ }}` / `{%tr %}` 占位符，多行表格用行循环，不再依赖"位置序号 + 裸下划线"定位。

- 理由：平台**已有 docxtpl 渲染流水线**（`opensca_scanner/opensca_scanner/core/report/docx_renderer.py`，配 `templates/docx/{default,dbll,financial}_template.docx`）。沿用它则无需自研定位逻辑。
- 收益：附录 B 的 A1（约 40 个表位硬编码）、A2（14 条小计按段落序号）、A3（三段评语文字相同无法区分）、A4（合并单元格特判）、A5（`____` 占位）、B.2 与 B.3（行数靠脚本增删）**一次性消除**。
- 备选（不推荐）：扩展书签 + 自研 XML 定位 —— 等于再养一套定位机制，且用不上现成渲染器。

**建议 2（C-2）：模板与「映射清单」成对版本化** —— `checklist_template.docx` + `checklist_template.map.yaml`（表/字段 → 数据源 → 填法 → 取值枚举），随模板版本一起冻结。

```yaml
# checklist_template.map.yaml（示意）
template: checklist_template.docx
version: 2026-09-21
fields:                                   # 单值字段
  report_no:   { bookmark: 评估结论速览, inject: cover }   # 由 report-params 注入
  rate_bc:     { mode: computed, source: checklist_scoring.summary.rate }
tables:
  t10_a1_clauses:  { bookmark: a1-机构管理8.1.1, rows: loop, source: items[A1] }
  t31_veto_gates:  { bookmark: 组件否决门检查结果, rows: loop, source: veto_gates }
  t47_evidence:    { bookmark: 附录-a-评估证据清单, rows: loop, source: evidence }
enums:
  grade: [优秀, 合格, 不合格, 不予评级]        # 见 C.4 Q1
  indicator_score: [符合, 部分符合, 不符合, 未评估, 不予计算]  # 见 C.4 Q2
```

收益：报告结构变更降级为"改配置"；附录 B.7 的回归检查（条款行数 105、无 `____` 残留、结论唯一、四处得分率一致）可脚本化。

### C.2 必改项：模板契约（R1–R7，评审时逐条勾选）

| # | 契约 | 解决的问题（附录 B 编号） | 验收方式 |
| --- | --- | --- | --- |
| **R1** | 所有待填位置使用 `{{ }}` 占位符，**禁止**裸 `____` 作为待填位 | A2、A5、C2 | 全文检索 `____` 命中数为 0 |
| **R2** | 逐条/多行表格改用 `{%tr for row in xxx %}` 行循环；模板只保留**表头 + 1 行样例**，行数由数据决定（**可增可减**） | A1、B.2、B.3 | 用 76 行与 105 行两套数据各渲染一次，表格行数随之变化 |
| **R3** | 勾选项不用"□ 改 ■"人工替换，整格由生成器写入单个值 | A5 | 10.1 三档勾选有且仅有一个 `■` |
| **R4** | 凡可能取"不予计算 / 不予评级 / 未评估"的列，其枚举必须在映射清单中**显式声明** | C1、C2 | 清单 `enums` 段存在对应键 |
| **R5** | 签署栏角色行改为行循环；模板内**不出现任何真实人名** | D2 | 换一组参数重新导出，输出随之变化；缺省留空 |
| **R6** | 新增「修订记录」表（版本 / 日期 / 修订人 / 修订说明 / 影响范围），行循环 | D1 | 导出报告中该表存在且含当前版本行 |
| **R7** | 保留现有 64 个书签命名约定（供人工导航与评审定位）；建议为每张需填表补一条**表级书签**（如 `t31-否决门`） | A1（可读性） | 书签总数 ≥ 64，表格书签按约定命名 |

> 说明：R7 与 C-1 不冲突——书签用于**人和评审**定位，占位符用于**程序**定位；两者并存，不互为前提。

### C.3 建议改（P1，不阻塞 P0）

| # | 建议 | 理由 | 涉及附录 B |
| --- | --- | --- | --- |
| P1-1 | 表31 否决门 7 行的「检查项」文本**数据驱动**，不在模板写死 | 换标准/换行业即需改模板，与 C-2 思路相悖 | C5 |
| P1-2 | 表34 增加「隐患编号」列，与 T41/T42 的 R-01… 一一对应 | 当前只能靠文字对齐，改一处漏一处 | D4 |
| P1-3 | 附录 C 参考标准表（模板内 7 项）与正文实际引用对齐（实测正文引用 4 项） | 未被引用的标准不应列入 | C6 |
| P1-4 | 第五章 23 项二级指标拆为"定量（有阈值）/ 定性（枚举）"两类，各自声明取值与分母 | 该章是全表唯一没有事实源的部分 | C3、C4、D3 |
| P1-5 | 三段模块评语改为 `{模块名} 主要优势/不足` 的结构化写法或表格 | 三段文字完全相同，无法稳健定位 | A3 |

### C.4 需要拍板的口径（附建议默认值，可直接采纳）

| # | 待决 | **建议默认值** | 依据 |
| --- | --- | --- | --- |
| **Q1** | 评分「等级」是否增加第三态"不予评级" | **增加**：`等级：优秀 / 合格 / 不合格 / 不予评级（原因）` | 实测：A 模块整体未评估时三档填不下，只能把说明塞进格子（附录 B C1） |
| **Q2** | 第五章 23 项评分规则 | 分两类：**定量项**分母统一为"**组件数**"（平台内可数，例："编码语言覆盖率 = 含该语言的组件数 ÷ 组件总数"）；**定性项**用枚举 `符合/部分符合/不符合/未评估/不予计算`，与第三章口径统一；「综合评分」在存在未采集项时**不拼凑**（维持现状） | 附录 B C3/C4/D3；5 版报告至今该章只能写"不予计算" |
| **Q3** | 通过 / 不通过口径 | 三条硬规则：① **否决门不通过 → 一律不达标**；② 已判定项得分率 < 60% → 不合格；③ **覆盖率 < 0.9 时只给"不予评级 / 有条件"** | 与现报告一致；③ 防"少填多得"（ft-01 实测可判 8/105 却算出 31.2%） |
| **Q4** | 成熟度木桶维度与档位 | 按**检查域**取最低；`≥0.9→5 级 / ≥0.8→4 级 / ≥0.7→3 级 / ≥0.6→2 级 / 其余→1 级` | 当前无档位定义，报告只能写"未评估" |
| **Q5** | "不适用"谁有权判定 | 评估人可随时改；但**提交时由 ADMIN 复核不适用清单** | 不适用直接影响分母，是"少填多得"的入口之一 |
| **Q6** | 冲突豁免边界 | 允许 ADMIN 豁免 + 报告并列展示（实测为准、人工判定、已提请复核）；**豁免率 > 20% 不得判 PASS** | "以实测为准"是硬要求，豁免须留唯一出口且可度量 |
| **Q7** | 签署栏默认角色集 | 保留 4 角色，但**由数据行给出**：客户可删"被评估方确认"、可加"复核人 / 技术负责人" | 与 R5 一致 |

### C.5 推进顺序与工作量

模板改造是**文档工作**，可与 P0 代码开发并行，不需要等开工：

| 步骤 | 内容 | 落地契约 | 量级 |
| --- | --- | --- | --- |
| 第一步（先覆盖约 80% 风险） | 只改三处：**逐条判定表（14 张）**、**14 条子模块小计**、**结论区**（周期符合率 / 成熟度 / 10.1 / 改进建议 / T0 速览 / T30） | R1、R2、R3、R5、R6 | 约 1–2 人日（机械替换为主） |
| 第二步 | 其余表格 + P1-1 ~ P1-5 | 全部 | 约 1 人日 |
| 第三步 | 冻结模板版本 + 编写映射清单 + 跑附录 B.7 回归 | C-2 | 约 0.5 人日 |

**建议分工**：① 口径落在本附录 C.4（你拍板）→ ② 模板归属方按 R1–R7 改模板 → ③ **生成器/服务改为"按映射清单定位"属于代码改动，需单独批准** → ④ 用现有 5 版报告做改造前后对照。

### C.6 验收（复用现成资产，无需新开发）

按附录 B.7 执行，验收点：逐条判定表条款行数 = 105；全文无残留 `____`；表31 第 8 行有值且与逐项结果自洽；签署栏随参数变化、缺省留空；10.1 三档勾选唯一；**子模块小计 / 模块合计 / T27 汇总 / T0 速览四处得分率互相一致**（实测曾因修改 A 模块判定而漏改 T28 象限结论）。

### C.7 与设计的耦合（采纳 C 之后需要同步修改的章节）

| 本附录项 | 设计文档受影响处 | 需要的改动 |
| --- | --- | --- |
| C-1（docxtpl 化） | §7.2 模板占位符与表格填充策略 | 由"按表序号定位"改写为"模板 + 映射清单渲染" |
| C-2（映射清单） | §2.1 `ChecklistReportService`、§7.2 | 新增 `checklist_template.map.yaml` 作为受管资产；渲染前校验清单与模板版本一致 |
| R2（动态行） | §2.1、§7.2 | 明确"数据行一律由渲染器增删，模板只提供表头与首行样式" |
| Q2（第五章评分规则） | §6 合成引擎输入、§10.2 Q1 | 规则补齐前，第五章**不入自动评分**，只能定性；补齐后并入 |
| Q1 / Q3 / Q4（口径） | §6.2 计分、§6.4 否决门、§6.6 成熟度、§10.2 Q2/Q3 | 阈值与枚举取值以本附录 C.4 为准 |

---

## 附录 D：实现记录（2026-09-21，Python 侧首批）

> **性质**：实现落地记录，**不是设计变更**。记录本批次实际交付的范围、验证证据、与 §1–§10 的偏差，以及明确未做的部分。
>
> **范围**：仅 §2.3 中「不需要改扫描服务」的四项纯逻辑能力 + 导入器。持久化（§3 V12）、API（§4）、前端（§8）**未实施**。

### D.1 第一批：Python 侧交付（13 个新文件，全部新增、未改任何既有文件）

| 文件 | 职责 |
| --- | --- |
| `core/checklist/models.py` | 判定枚举、计分权重、条款/应答/事实/评分结构；冲突消解 `resolve_response()`（取更严一方，豁免是唯一出口） |
| `core/checklist/scoring.py` | 计分与分母、覆盖率、材料缺口、否决门 7 项、成熟度木桶、等级与结论 |
| `core/checklist/autofill.py` | 12 条自动回填规则（纯函数）；制度类条款永不预填、无数据不猜 |
| `core/checklist/manifest.py` | 映射清单加载与校验（缺键、枚举）、`thresholds_from_manifest()` |
| `core/checklist/renderer.py` | 上下文装配 + docxtpl 渲染；严格模式校验不过**不产出**报告 |
| `core/checklist/importer.py` | 检查表 docx 导入：去领域化、模块映射、关键项、幂等 checksum、未归模块报警 |
| `core/checklist/__init__.py` | 公开 API |
| `rules/checklist_template.map.yaml` | 报告模板伴生契约（54 根键 / 24 循环表 / 12 枚举 / 口径） |
| `rules/checklist_import_map.yaml` | 检查表导入映射（19 条术语替换 + 17 条模块规则 + 关键项来源） |
| `templates/docx/checklist_template.docx` | 修正后的报告模板（见附录 C） |
| `tests/test_checklist_{engine,renderer,importer}.py` | 49 个用例锁口径 |

### D.2 验证证据

| 层 | 结果 |
| --- | --- |
| 新增单测 | **49 通过**（engine 22 / renderer 12 / importer 15） |
| 既有套件回归 | `1115 passed, 4 skipped`，另有 **1 个既有失败**（`test_service_hardening.py::TestScannerClientSendsInternalToken`：断言 `X-Internal-Token` 出现 3 次、实际 4 次；该 Java 文件 git 无改动、HEAD 同为 4 次，与本批无关，未修） |
| 端到端回归 | 用导入器读真实 105 条检查表 → 14 个模块得分与已发布的 v1.3 **逐一一致**（合计 54/210 = 25.7%，等级不合格、结论不达标） |
| 端到端渲染 | 14 张判定表 / **105 行**、0 残留占位、51 张表、0 未渲染标记 |
| 端到端冲突 | 人工「符合」+ 实测「不符合」→ 有效判定取实测、冲突类型「实测更严」、证据列并列展示 |
| 导入器交叉验证 | 模块分布 `A1 4 / A2 13 / A3 5 / A4 4 / B1 15 / B2 7 / B3 9 / B4 26 / B5 2 / C1 12 / C2 2 / C3 1 / C4 4 / C5 1`，与 v1.3 的逐条映射完全一致；未归模块 0 条 |

### D.3 与设计的偏差（三条，均已在实现中显式处理）

| # | 偏差 | 原因与处理 |
| --- | --- | --- |
| 1 | **【K】关键项来源**：设计未明确。实现为「清单自带「关键项」列 > 配置的关键词表 > 空」，本检查表无该列故 K = 0 条 | v1.3 报告里的 31 条 K 是我按 GB/T 口径**自行标注**的，不是清单给的。平台不臆造关键项；【K】不加权，留空不影响得分。若需保留，在 `checklist_import_map.yaml` 的 `key_items.content_any` 补关键词即可 |
| 2 | **否决门规则更细**：§5.1 给的是"条款特征 → 数据来源"的映射，实现把其中 3 项改为**显式事实**驱动（`has_alternative_analysis` / `external_registry_only` / `audit_report_present` 等，取不到即"未评估"而非推断） | 结果：自评数据的门分布由 v1.3 的「通过 2 / 不通过 2 / 部分 2 / 未评估 1」变为「通过 3 / 不通过 3 / 部分 1 / 未评估 0」，结论同为**不通过**。新版更可解释：每一项都能追到具体事实 |
| 3 | **等级分档边界**：实现用 `≥ excellent_min` 语义，默认 `excellent_min=91 / qualified_min=60` | 对齐模板 T9 的「91~100 优秀 / 61~90 合格 / <60 不合格」，消除边界歧义；阈值从清单 `rules.pass.grade_bands` 读取，可配置 |

另有一条实现取舍需记录：**`item_no` 采用 `{模块}-{模块内序号}`**（如 `C2-2`），而非 §10.2 Q12 建议的 `域序号-一级序号-条款序号`。理由：报告可读、与已发布报告一致。代价是**清单换版且模块内条款顺序变化时，`item_no` 需要迁移映射**——这正是 §9.1 P2「模板版本 diff 与条款变更影响提示」要解决的事，`ImportResult.checksum` 已为它预留了判定依据。

### D.4 本批明确未做

| 未做 | 归属 |
| --- | --- |
| `V12` 迁移 + 12 张表 + 回滚脚本（§3.4） | §9.1 P0 剩余部分 |
| Spring API（`com.opensca.api.checklist`，§4） | 同上 |
| 前端 4 个页面（§8） | 同上 |
| 扫描服务侧内部端点（报告渲染端点） | 当前渲染在 Python 包内直接完成，服务化需要时再加 |
| xlsx 导入（`openpyxl`，§10.2 Q7） | §9.1 P2；当前运行环境未安装该依赖 |
| 模板版本 diff / 条款变更影响提示 | §9.1 P2 |
| 本地 lint：`ruff` / `mypy` 本机未安装（无网络），**未跑成项目 lint** | 建议 CI 跑一次后再合并 |

### D.5 运行方式（当前形态：库 + 脚本）

```python
from opensca_scanner.core.checklist import (
    import_checklist_docx, Facts, ItemResponse, Verdict,
    apply_autofill, resolve_response, summarize, build_context, ChecklistReportRenderer,
)

imported = import_checklist_docx("供应链安全检查表.docx")   # 105 条 + 模块映射 + checksum
responses = {}
apply_autofill(imported.items, facts, responses)            # 机器预填（制度类不填）
responses["C2-2"].manual_verdict = Verdict.CONFORM          # 人工填写
for response in responses.values():
    resolve_response(response)                              # 冲突消解（取更严者）
summary = summarize(imported.items, responses, facts)        # 计分/覆盖率/否决门/材料缺口
context = build_context(..., items=imported.items, responses=responses,
                        summary=summary, facts=facts, blocks={...})
ChecklistReportRenderer().render(context, "report.docx", params=params)
```

### D.6 第二批：数据层（V12，2026-09-21）

| 交付 | 说明 |
| --- | --- |
| `spring-api/src/main/resources/db/migration/V12__checklist_assessment.sql` | 12 张新表 + `report.assessment_id`（加列/外键/索引），按 §3 的表设计落地 |
| `spring-api/src/main/resources/db/rollback/V12__checklist_assessment.rollback.sql` | 成对回滚：按"先依赖方后被依赖方"顺序删除，含数据丢失告警 |

**实现中确认的三个约束**（§3 未覆盖，写在此处避免后人踩）：

1. **迁移文件随 jar 打包** —— `Dockerfile` 只 `COPY` 构建产物，所以改了迁移**必须重建镜像**；实测 `docker restart` 不生效（Flyway 看不到 V12），`docker compose build + up` 才生效。这也意味着"改迁移"是一次发布动作，不能只改文件。
2. **`report.business_task_id` 是 NOT NULL 的既有约束** —— 检查表报告约定写作 `chk:{assessment_id}`（扫描报告写扫描的 business_task_id），**没有**为它放宽既有约束。服务层必须遵守这一约定，否则插入报告会失败。
3. **多态引用不建 FK** —— `checklist_evidence.ref_type/ref_id` 指向 finding/asset/sbom/… 多张表，建 FK 会引发级联误删；改为读取时按 `ref_type` 二次做租户校验。`report → checklist_assessment` 用 `ON DELETE SET NULL`：删作业不应被报告行卡住。

**验证证据（四步，均为实际执行）**

| 步骤 | 结果 |
| --- | --- |
| 1. 基线快照 | 25 张表；`report` 7 列；Flyway 最新 V11 |
| 2. 应用 V12（重建镜像 → Flyway 正常路径） | Flyway `version=12 success=1 (681ms)`；表数 25 → **37**，**未丢任何表**；核对通过：`report.assessment_id` 存在且可空、**21 个外键**（含 `fk_report_assessment` = SET NULL）、13 个唯一键（`uk_response` / `uk_item_no` / `uk_section_path` / `uk_summary_assessment` / `uk_assessment_scan` / `uk_checklist_template` / `uk_version_no` / `uk_veto_gate` / `uk_terminology_*`）、12 张表均 InnoDB + utf8mb4_unicode_ci（与既有表一致） |
| 3. 执行回滚脚本 | 表数 37 → **25**（回到基线）；checklist/terminology 表**零残留**；`report` 回到 7 列；**无附带损伤**（既有表一张没少） |
| 4. 恢复（清 V12 历史行 → 重启 → Flyway 重跑） | Flyway 重新应用成功；12 张表回归；平台冒烟全部正常：登录 + `/projects`(12) + `/scans`(36) + `/findings?projectId=50`(53) + `/assets`(22) + `/reports`(184) + `/license-policy/evaluate` + `/compliance/controls`(6) |

> 回滚是在**表为空**的阶段验证的（迁移刚应用、无业务数据），因此没有数据丢失。`flyway_schema_history` 的 V12 行被删过一次再重跑——那是为了在同一次会话里把回滚验证完再恢复，**不是**生产操作；生产回滚应连服务版本一起回退（见回滚脚本头部说明）。

**本批未做**：业务表的数据写入（导入落库、应答 upsert、快照计算）与 Java 服务层/控制器——即 §4 的 API 层，属第三段。

---

### D.7 第三批：填写闭环（免前端），2026-09-21

**用户决策**：在「A 免前端填写闭环 / B 直接做 Java 接口层 / C 一次做到底」中选 **A** ——
先把"人员填写"这一环补上、不动 Java；同一套导出/导回逻辑将来被前端直接复用
（CSV 换成 HTTP 只是换载体，IO 语义不变）。

**本批定位**：把已交付的内核（导入器 / 自动回填 / 冲突消解 / 评分 / 渲染）接成
"评估人今天就能用"的闭环，并补上一直缺失的一环 —— **条款 → 自动回填规则的绑定表**。
没有这张表，"结合技术检测"是空转：12 条规则写了、但没有任何条款指向它们。

#### D.7.1 交付清单（4 个新文件 + 5 处既有文件改动）

| 文件 | 新增/改动 | 作用 |
|---|---|---|
| `core/checklist/facts_source.py` | 新增 | 事实取数与序列化：平台 API → `Facts` → JSON；`MANUAL_FACT_KEYS` 标注平台取不到、必须人工确认的字段 |
| `core/checklist/fill_form.py` | 新增 | 填写表导出 / 导回 / 合并（CSV，UTF-8 BOM，Excel 双击可读） |
| `core/checklist/cli.py` | 新增 | 子命令 `facts` / `rules` / `export-form` / `import-form` / `report` |
| `tests/test_checklist_fill_form.py` | 新增 | 39 个用例（导回校验、留空口径、GBK、多行单元格、合并、事实序列化、CLI 闭环） |
| `rules/checklist_import_map.yaml` | **改动** | 新增第 4 段 `auto_rules`：条款 → 规则绑定表（9 条，含 "为什么绑这个条款"） |
| `core/checklist/importer.py` | **改动** | 应用绑定表 + 校验（`expect` 关键词不符即报错，见 D.7.3） |
| `core/checklist/models.py` | **改动** | `MARKS` 上提为模块常量（原先是 `manifest.py` 函数内的局部量，`fill_form` 需要同一份标记集） |
| `core/checklist/manifest.py` | **改动** | 改引用上提后的常量（消掉第二份定义） |
| `core/checklist/__init__.py` | **改动** | 导出新 API |

注：本批**没有修改任何已跟踪文件**（改动都落在上一批新增的 `core/checklist/` 目录内），
HEAD 仍为 `61b850ae`。

#### D.7.2 条款 → 规则绑定表（**需业务复核，本批按建议稿落地**）

| 规则 | 规则语义 | 绑定条款 | 为什么绑它（条款原文要点 ↔ 事实判据） | 本次实测结论 |
|---|---|---|---|---|
| R1 | 是否含中危以上安全漏洞 | `C2-1` | "对第三方组件开展安全风险评估和**漏洞扫描**" ↔ 漏洞严重性分布 | 不符合（51/53 中危以上） |
| R2 | 是否使用高风险/停更组件 | `C2-2` | "禁止使用存在高安全风险隐患或**已停止维护**的第三方组件"（逐字对应） | 不符合（13/13 组件命中） |
| R3 | 成分分析与依赖掌握 | `B3-7` | "构建软硬件/服务**构成图谱**，可追溯至第一级供应商" ↔ SBOM + 拓扑 | 符合（SBOM 1 份、拓扑 14 节点） |
| R4 | 许可证完整规范 | `B3-6` | "在技术文档中声明**开源限制性**、知识产权等情况" ↔ 许可证判定覆盖面 | 部分符合（1 项未声明） |
| R5 | 组件清单与报告 | `C5-1` | "提交**第三方组件使用清单**" ↔ 组件清单条数 + SBOM | 符合 |
| R7 | 内部资产库引用 | `C1-10` | "是否使用第三方**互联网代码托管平台**" ↔ 是否仅从内部源取件 | 不符合（实测外部源） |
| R9 | 替代品与停更分析 | `B2-6` | "考虑核心模块的**替代策略**" ↔ 是否做过替代品分析 | 不符合 |
| R10 | 源代码审计报告 | `C3-1` | "工具与人工核查相结合开展**源代码审计**并形成报告" | 未预填（待人工确认是否有报告） |
| R11 | 部署安全配置 | `B3-8` | "实行安全部署和配置，并提供**安全配置基线**" | 未预填（待人工确认） |

**有意不绑（不是遗漏）**：`R6` 资产库收录（判据是"资产清单是否覆盖扫描组件"，没有条款在问这个）、
`R8` 许可证缺失整改、`R12` 许可证冲突处理（条款侧只能落到"熟悉知识产权、防止侵权"，语义不等价）。

**R0 红线仍然生效**：制度 / 预案 / 培训 / 协议 / 定期监督检查 / 设岗位负责人 类条款**永不绑定**，
始终 `NOT_ASSESSED`，由人工填写或进材料缺口清单。本批绑定的 9 条全部落在技术/可核验条款上。

**防条款号漂移**：条款号是位置产物（`模块-序号`），检查表增删一条就整体漂移。绑定表因此带
`expect` 关键词，导入时逐条比对条款正文；不符即报错（`binding_problems` 非空 → `ImportResult.ok=False`），
**不照绑**。真实 105 条检查表上 `binding_problems` 为空，`expect` 全部命中。

#### D.7.3 端到端验证（真实 105 条检查表 + 运行中的平台，全部走 CLI）

| 环节 | 结果 |
|---|---|
| `facts --project-id 50` | 53 条发现（critical 1 / high 16 / medium 34 / low 2）、13 个组件、SBOM 1 份、拓扑 14 节点 3 边、扫描 2 次（完成 1 次）；与既有接口原始返回**逐项一致**（不是编的） |
| `export-form` | 105 行；绑定 9 条，其中 **7 条按技术检测预填**（R10/R11 因人工确认事实未提供而跳过 = 正确行为） |
| `import-form` | 105/105 已填、0 错填；覆盖率 100%；预检当场给出得分与结论 |
| `report` | 45,281 字节；51 张表；**0 残留占位符**；判定表承载全部条款 |
| 与 v1.3 差异归因 | **仅 C2-1 变化**（符合 → 不符合，"实测更严"），因此 54 → 52 分、25.7% → 24.8%；其余 104 条逐条一致 |
| 冲突呈现 | 3 项冲突（C2-1 实测更严；B3-7、C5-1 人工更严——只记录不阻断，符合设计） |

#### D.7.4 本批确立的 4 条口径

1. **填写表留空 = 未评估**，绝不按"不符合"处理；纯标记（`—` / `■` / `□`）同样视为未填。
   想写"不符合"就必须写出"不符合"四个字 —— 这条守的是"不替被评估方下结论"。
2. **事实取不到就是 `None`，不是 `0`**。`0` 是"查了，没有"，`None` 是"没这项数据"；
   依赖未确认事实的规则不预填，而不是按最宽松/最严假设置。
3. **组件口径取"按项目"的许可证评估结果**（`license-policy/evaluate`），不用 `/api/assets`
   —— 后者目前忽略 `projectId` 过滤、返回全库资产，拿来做项目级口径会串项目。
4. **填写表列名用中文、解析按列名**（不按列序号），因此列可调序、可插统计列；
   同时对表格里多出来的条款号、重复条款号、无法识别的判定一律**报错并拒绝出报告**，
   不静默丢弃（丢的是人填的判定）。

#### D.7.5 本批明确未做

- **Java 接口层与前端 4 个页面**（路线 B/C）：V12 的 12 张表仍无写入通路；本批所有数据留在文件层。
- **报告第二/六/七/八章等"无技术事实源"的章节**：CLI 通过 `--blocks` 交由调用方装配
  （标准清单 / 产品清单 / 测评方法 / 系统信息 / 风险与处置 / 证据清单）。缺 `--blocks` 时
  **渲染直接失败并提示缺哪些根键**，不静默产出半成品报告。
- **第五章 23 项二级指标**：仍只能写"不予计算"（唯一无事实源的部分）。
- 未提交（`git` 仍为未跟踪状态），未推送。

#### D.7.6 已知缺口（下一批的输入）

- `--blocks` 现在靠调用方（演示用 `work/blocks_105.py`）；服务侧应把它固化为
  "从平台读标准清单 / 产品清单 / 证据清单"的查询，否则每次评估都要手写一份。
- 绑定表是**业务判断**，本批按建议稿落地：9 条已绑 + 3 条有意不绑，建议由评估业务确认后固化。
- `facts_from_platform` 里 `components_with_vulns` 已按"组件类发现去重"计算（排除 semgrep/secret
  这类 `componentName` 是文件路径的代码类发现）；历史报告里该数字是硬编码的组件总数，
  口径已修正，属**改进**而非回归。

---

### D.8 填写闭环的 IO 契约（B / C 的换载点）

**这张表的用途**：B（Java 接口层）与 C（前端页面）**不是重写**，而是把下面 6 份 IO 从"文件"换成
"HTTP / 界面"。只要 IO 语义不变，`models / autofill / scoring / renderer` 与报告模板**一行都不用改**。

| # | 现在的形态 | 语义 | 设计 §4 端点（B） | 前端（C，§8.1） |
|---|---|---|---|---|
| 1 | `facts.json`（`Facts` 全字段） | 作业绑定的技术事实快照 | `POST /assessments/{id}/autofill` 内部聚合（`AutoFillFacts`）；**建议补** `GET /assessments/{id}/facts` 只读端点（调试 + 前端展示都要看它） | `AssessmentDetail` 概览页「技术事实」卡 |
| 2 | `fill-form.csv`（导出） | N 行 ×（只读列 + 3 个填写列） | **建议补** `GET /assessments/{id}/fill-form.csv`（离线填写与留档；评审方常要求纸质/表格留痕） | `AssessmentDetail` 逐条填写 Tab（在线填的是同一个 `ItemResponse`） |
| 3 | `responses.json`（导回） | 逐条人工判定 | `PUT /assessments/{id}/responses/{itemId}`、`POST .../responses:batch` | 同上，逐条保存 |
| 4 | `blocks.json` | 无技术事实源的章节（标准清单 / 产品清单 / 测评方法 / 风险与处置 / 证据清单） | **服务侧装配**（§7.5 的 51 张表 → 数据源映射）；`GET .../report/preview-context` 可先看 | 报告 Tab 预览 |
| 5 | `params.json` | 报告编号 / 密级 / 日期 / 签署栏 | `POST /assessments/{id}/report` 的 `{signerJson}`（§7.3） | 报告 Tab 签署栏表单 |
| 6 | `report.docx` | 成品 | `GET .../report/download` | 下载按钮 |

**字段级对齐（已核对，B 可直接吃，不需要映射层）**

| `responses.json` | 设计 §3.2 / §4.3 对应物 |
|---|---|
| `verdict: "PARTIAL"` | `checklist_response.verdict` VARCHAR(16)：**枚举名**、`NOT NULL DEFAULT 'NOT_ASSESSED'`。留空的条款写 `NOT_ASSESSED`，与列默认值一致（CSV 里的中文标签只出现在人看的表格里） |
| `situationNote` | `situation_note` TEXT |
| `responder` | `responder` VARCHAR(120) |
| `evidences[].evidenceType="TEXT"` + `note` | `checklist_evidence`：**response 行没有证据列**，所以「证据简述」落到证据表（`evidence_type=TEXT`） |
| （不出现） | `effective_verdict` / `conflict_flag` / `conflict_type` 由服务端消解后落库 —— 冲突裁决是服务端职责，**不能让离线文件决定** |

> 绑定表状态已落成机器可读键 `auto_rules_status: 建议稿（待评估业务确认）`（`checklist_import_map.yaml`），
> CLI 的 `rules` / `export-form` / `import-form` / `report` 每次都会把它打印出来：
> 未确认的绑定不允许被当成既定规则。

**一处尚未对齐（B 必须先定，本批仅登记）**

设计 §3.2 要求 `machine_evidence_json` 是**结构化数组**（`[{"type":"FINDING_LIST","severity":"medium","count":51,"url":"/api/findings?..."}]`，
供前端做跳转链接），而 Python 侧目前只产出**给人看的字符串**
（`实测 51/53 条为中危及以上（critical 1 / high 16 / medium 34）`，报告直接用它）。两者不等价：

- 结构化 → 界面能点、能跳，但报告侧要再拼一次文本；
- 字符串 → 报告直接用，但界面点不了。

**推荐**：让规则**同时产出两者**（`AutoFillResult` 增 `evidence_json`，字符串由它渲染出来），
避免两处各写一份文本导致口径漂移。这要改 12 条规则的返回值，属 B 的范围。

**换载时不需要跟着变的（"同一套 IO"的边界）**

- 不改：`core/checklist/{models,autofill,scoring,renderer,manifest}.py`、
  `rules/checklist_template.map.yaml`、报告模板 `checklist_template.docx`；
- 只新增两处适配：Java 侧 `FactAssembler`（MySQL → `Facts`）与 `ResponseImporter`（HTTP/CSV → `ItemResponse`）。

**两条红线必须跨层保持**

1. **留空 = 未评估**（`NOT_ASSESSED`）：界面与接口都不得把空值默认成"不符合"；
2. **未确认的事实**（`MANUAL_FACT_KEYS`）在界面上必须显示"未确认"，不得渲染成 `否`。
---

### D.9 决策记录：口径留在 Python（甲），2026-09-21

**用户拍板**：选甲 —— **口径只有一份实现、永不漂移**；代价是平台对扫描服务多两个运行时依赖
（口径合算 / 文档渲染），且"Python 挂了 summary 只能读快照"这件事被明确接受。

**决策理由（用代码核过，不是偏好）**

1. `spring-api/pom.xml` 里**没有任何 docx 库**（无 POI、无 docx4j），`ReportService` 只做
   MinIO 列举与下载、**不生成文档** —— 模板导入要读 docx、报告导出要写 docx，两侧都绕不开 Java 没这个能力；
2. 口径（12 条规则 / 冲突消解 / 评分 / 渲染）已在 Python 侧用**真实 105 条检查表 × 5 版报告**
   逐条验证过（E2E 得分与已发布报告一致）；在 Java 重写一遍 = 两份实现 + 必然漂移；
3. 既有代码的先例一致：`service/routers/internal_graph.py` 的注释就写着"两端各写一遍必然出现口径漂移"，
   供应链拓扑已经按这个模式落地（口径留 Python，Java 只取数与展示）。

**职责边界（以后 review 的检查项）**

| 归 Python（唯一实现） | 归 Java |
|---|---|
| 检查表 docx 解析（术语去领域化 / 模块映射 / 关键项 / 绑定校验） | 事实聚合（MySQL → `Facts`，按项目 + 租户） |
| 12 条自动回填规则判据与理由文案 | 持久化（V12 十二张表）、状态机 |
| 冲突消解（取更严）、豁免后处理 | 租户隔离、判权（`TenantScope`）、审计 |
| 计分 / 分母 / 覆盖率 / 否决门 / 成熟度 / 结论 | MinIO 原件与报告对象、报告行登记 |
| 报告上下文装配与 docx 渲染 | 内部调用编排与降级 |

**接口**：`/api/internal/checklist/**` + `X-Internal-Token`（`require_internal_token`，fail-closed）。
**反向约束**：接口层**不提供**任何"在 Java 里重算一遍"的分支；`engine_version` + `payload_hash` 落库，
使"同输入同输出"可复核。

**降级策略（已计入风险登记册 #13）**：`summary` 优先读落库快照；扫描服务不可用时**只读快照并显式标注
`live=false`**，不静默给旧值；导出是显式交互，失败即报错、不产半成品。

**连带修订**：§5.2「规则引擎实现位置」的"位置"一行已被本决策取代（该节其余各行仍适用）；
§10.1 新增 #13（运行时依赖）、#14（防"顺手在 Java 里再算一遍"）、#15（路径分隔符与节点名冲突）。

---

### D.10 第 ① 段完成：事实聚合与模板导入落库（Java 侧），2026-09-21

**路线**：§D.9 的甲（Java 管治理，Python 管口径）。本段交付「事实聚合 + 规则绑定落库」并在真实平台上验证。

#### D.10.1 交付清单

**新增 Java（7 个主文件 + 1 个测试）**

| 文件 | 作用 |
|---|---|
| `api/checklist/ChecklistFacts.java` | 事实快照 DTO；字段名与 Python `Facts` 同契约（`@JsonProperty` 全量声明） |
| `api/checklist/ChecklistFactAssembler.java` | MySQL → 事实快照（六个既有表，只读；先校验 `project.tenant_id` 归属） |
| `api/checklist/ChecklistFactsController.java` | `GET /api/checklist/facts`（只读，供独立核对与前端"技术事实"卡） |
| `api/checklist/ChecklistEngineClient.java` | 调扫描服务口径端点（复用 `business-url` + `X-Internal-Token`，与 `ScannerClient` 同模式） |
| `api/checklist/ChecklistTemplateService.java` | 预览（不落库）+ 入库（模板/版本/分组树/条款，含 `auto_rule_code`，同 checksum 幂等） |
| `api/checklist/ChecklistTemplateController.java` | `POST /api/checklist/templates/import/preview` + `/import/commit` |
| `api/checklist/ImportCommitRequest.java` | 入库载荷 DTO（`jakarta.validation` 校验） |
| `src/test/java/.../ChecklistFactAssemblerTest.java` | 7 个用例：口径、契约漂移守门、安全 |

> 比原清单**多一个文件**：`ChecklistFactsController`。加它是因为本段验收要求"事实聚合能被独立核对"——
> 只藏在回填流程里就只能靠日志，无法在平台上验证；且前端"技术事实"卡也需要它。

**改动既有文件（2 处，均纯增量、0 删除，`git diff --numstat` 实测各 +3 行）**

| 文件 | 改动 |
|---|---|
| `service/fastapi_app.py` | import + 注释 + `include_router`（与既有 19 个注册同形） |
| `api/audit/AuditService.java` | 新增 `ACTION_CHECKLIST_TEMPLATE_IMPORT` 常量（沿用既有"动作名集中在 AuditService"的约定；原计划放在新包内，权衡后从惯例） |

**不改**：`pom.xml`（甲路线不需要 docx 依赖）、Flyway 迁移（V12 已覆盖 `auto_rule_code` 等全部列）、
`AppConfig`（`/api/**` 已挂拦截器）、`AuthInterceptor`（见 D.10.3）。

#### D.10.2 端到端验证（真实 105 条检查表 + 运行中的平台）

| 环节 | 结果 |
|---|---|
| 预览 | 105 条、绑定 9 条、`bindingProblems` 空、`autoRulesStatus` 透传为「建议稿」、原件落对象存储；**库内版本/条款行数不变**（预览不落库） |
| 入库 | `templateId=1 / versionId=1 / versionNo=1 / status=DRAFT / itemCount=105 / sectionCount=31 / boundCount=9` |
| 库内核对 | `checklist_item` **105 行**、其中 `auto_rule_code` 非空 **9 行**且映射与建议稿**逐条一致**（`C2-1=R1 … B3-8=R11`）、31 个分组、**无孤儿条款**、`item_count` 回填为 105 |
| 中文完整性 | `HEX(name)` = `E4BE9B...`（真 UTF-8，不是 `???`）；条款正文、分组路径均中文正常 |
| 幂等 | 同 checksum 重复提交 → 同一 `versionId`、`idempotent=true`、**未新增条款行与版本行** |
| 事实聚合 | 发现 53（1/16/34/2）、组件 13、SBOM 1、拓扑 14-3、许可证 13（放行 12）、扫描 1/2 —— 与平台既有接口**逐项一致**；5 个手工确认项为 **`null`**（不是 `false`） |
| 跨语言契约 | Java 产出的事实 JSON 直接喂给 Python `facts_from_dict`：`finding_total=53`、`above_medium=51`、未确认项仍为 `None`、`scanned()` 成立 → **两侧口径一致，可自动回填** |
| 判权 | USER 调 `import/commit` → **403**；USER 读 `/facts` → 200（只读放行） |
| 回归 | Java `mvn test` **155/155**；Python `pytest` **1174 passed / 4 skipped**（唯一失败是本批之前就红的 `test_scanner_client_sends_internal_token`） |

验证脚本：`work/verify_segment1_java.py`（A–F 六组，全部通过）。

#### D.10.3 判权做法：为什么没动 `AuthInterceptor`

设计 §4.5 要求逐动作角色（模板导入/发布 ADMIN；作业填写 USER；复核/锁定/豁免 ADMIN），
而拦截器只有**路径前缀 → ADMIN** 的粗粒度表（5 个前缀），表达不了"同一前缀下 GET 放开、POST 限管"。

本段采用**模块内校验**：`ChecklistTemplateService.requireAdmin()` 用既有的 `TenantScope.isAdmin()`。
好处是不动共享鉴权件（既有 5 个前缀的行为零变化），且已验证 USER→403、只读放行。
**②段开工前会把这个决定连同"是否上提到拦截器做双保险"一起摊开**（方案与风险已在 §D.8/改动面清单里列过）。

#### D.10.4 验证逮到的两个真缺陷

**① 术语表原先只作用于正文，不作用于分组名（已修）**

真实导入后发现：正文已替换为「供应商」，但分组路径仍是「供应链厂商监督管理」——**6 个分组名中招**。
报告的分组列与界面树直接用分组名，于是同一份报告出现两套叫法。

- 修法：条款入库前，对 `domain / l1 / l2` 也过术语替换表；**模块映射仍用原表值**（映射规则是按检查表
  原文写的，用替换后的词匹配会让规则莫名失效）。
- 守门：`test_导入_分组名也去领域化`、`test_导入_模块映射仍按原表值匹配`。
- 复验：清理旧数据后重新导入，`分组名残留旧词 = 0`、`正文残留旧词 = 0`。

**② V12 的 `checklist_section` 自引用外键缺 `ON DELETE CASCADE`（未修，待决策）**

删除一个已导入的模板时报 `ERROR 1451`：`fk_section_parent` 外键约束失败——级联删除
version → section 时，子节点先于父节点被删，被 `RESTRICT` 挡住，**模板删不掉**。

- 影响：运维层面的"删模板"做不到（设计 §4.2 的归档路径不受影响；被作业引用时本就禁止删除）。
- 建议：新增 **V13** 迁移，把 `fk_section_parent` 改为 `ON DELETE CASCADE`（附回滚脚本）。
- 本批**没有**擅自加迁移（改 schema 属平台级变更，且当前可用"子→父顺序删"绕开）；
  需要的话我按 V12 的先例补 V13 + 回滚 + 四步验证。

#### D.10.5 与清单的偏差与遗留

- `sections[].itemCount` **未落库**：V12 的 `checklist_section` 没有该列，前端/服务端按
  `checklist_item.section_id` 聚合即可（本批只在预览载荷里回传，供界面直接用）；
- 入库**信任预览载荷**（不重新下载 docx 再解析）：模板导入是 ADMIN 动作、载荷由服务端生成，
  checksum 作为版本标识与幂等键；若后续要求更强保证，可改为"从对象存储回读并重解析"，代价是每次导入多一次往返；
- `machine_evidence_json`（结构化证据）仍空缺，与 §D.8 一致，**随 ② 一起做**；
- ②③ 未做：作业/填写/证据接口、合成与报告导出、前端页面；`checklist_response` 等 6 张表仍无写入通路。
- 验证遗留数据已清理：测试账号 0 个；平台保留一份**干净的模板**
  （`code=SUPPLY-CHAIN-CHECKLIST`、`name=供应链安全检查表（民航领域版）`、v1 `DRAFT`、105 条款 / 31 分组 / 9 绑定），
  ②段可直接用它发布版本建作业。
---

### D.11 V13 迁移 + 逐动作管理员限权（双保险），2026-09-21

**用户决定**：V13 与判权一起做。

#### D.11.1 V13：修 V12 的自引用外键缺陷

**缺陷**：`checklist_section` 的自引用外键 `fk_section_parent` 未声明 `ON DELETE`（默认即 `NO ACTION`＝阻断）。
删除路径 `checklist_template →(CASCADE) template_version →(CASCADE) checklist_section` 会级联删分组，
而子节点可能先于父节点被删 → **`ERROR 1451`，模板删不掉**。V12 时未暴露（表里没数据）。

**修法**：V13 把该外键改为 `ON DELETE CASCADE`（分组树是树、无环，级联安全；完整性仍由 FK 保证）。
交付 `V13__checklist_section_parent_cascade.sql` + 成对回滚（回滚只动约束、**不删数据**，与 V12 回滚不同）。

**因果验证（同一句 `DELETE FROM checklist_template`，只改 FK 定义）**

| 步骤 | FK 定义 | 结果 |
|---|---|---|
| 应用 V13 前（本会话实测） | `NO ACTION` | **ERROR 1451**（缺陷复现） |
| 应用 V13 后 | `ON DELETE CASCADE` | 删除成功，模板/版本/分组/条款**残留 0** |
| 执行回滚脚本后 | 回到 `NO ACTION` | **又变成 ERROR 1451** |
| 删 V13 历史行 + `docker restart` | Flyway 重新应用 → `CASCADE` | 删除成功 |

> 顺带再次验证了「迁移随镜像打包」：V13 在重新构建镜像后才生效，`restart` 看不到新文件。
> 另外记一条 MySQL 细节：**未声明 `ON DELETE` 的约束，`information_schema` 报的是 `NO ACTION`**
> 而不是 `RESTRICT`（两者对删除父行的行为一致）——验证脚本第一版的期望值就写错在这里。

#### D.11.2 逐动作管理员限权（拦截器 + 服务层，双保险）

`AuthInterceptor` 原有 `ADMIN_ENDPOINTS` 是**整前缀**规则（5 条，未改动），表达不了
"同一个 `/api/checklist/templates` 下 `GET` 放开、`POST .../import/**` 限管理员"。
本次**新增**（纯增量，既有 5 条零变化）：

- `ADMIN_ACTIONS`：`(HTTP 方法, 路径前缀)` 规则表，当前 1 条 —— `POST /api/checklist/templates/import`；
  注释里写明了 ②段要补的项（版本发布/归档、作业复核/锁定/重开/冲突豁免）；
- 匹配逻辑抽成**静态包级方法** `isAdminAction(method, path)`，因此能单测（不必构造拦截器的 3 个依赖）；
- 命中且非 ADMIN → 403，并记一条 **WARN 日志**（普通用户尝试管理员动作属安全事件，不能只回 403 不留痕）；
- 服务层 `ChecklistTemplateService.requireAdmin()` **保留**——这是有意的双保险：拦截器改动集中在一处、
  一旦被后人放宽影响全局；服务层校验跟着业务代码走。两层都在，任一层都拦得住。

#### D.11.3 验证证据

| 项 | 结果 |
|---|---|
| V13 因果链 | 见 D.11.1 表（成功 → 回滚后 1451 → 重新应用后成功） |
| 判权 | USER 调导入预览 **403**；ADMIN 调同一接口 **200**；USER 读 `facts` **200**（未误伤只读） |
| 双保险确实生效 | 容器日志出现 `管理员动作被拒: method=POST path=/api/checklist/templates/import/preview role=USER` —— 证明是**拦截器**先拦的，而非仅服务层 |
| 冒烟 | 6 个既有接口与基线逐项一致（projects 12 / scans 36 / findings 53 / reports 184 / compliance 6 / assets 22） |
| Java 单测 | **161/161**（新增 6 个 `AuthInterceptorTest` 用例：预览与入库限管理员、只读放开、同路径其它方法不限、大小写不敏感、不误伤其它前缀、脏输入不抛） |
| Python 全量 | **1175 passed / 4 skipped / 0 failed**（此前那个长期“假红”的守卫测试已转绿） |
| 平台最终状态 | 模板 1（`SUPPLY-CHAIN-CHECKLIST` v1 DRAFT / 105 条款 / 31 分组 / 9 绑定）；验证账号已清 0 |

#### D.11.4 顺手修掉一个长期"假红"的守卫测试

`tests/test_service_hardening.py::test_scanner_client_sends_internal_token` 一直失败（本批之前就红）：
它断言 `ScannerClient.java` 里 `X-Internal-Token` 出现 **3 次**，而文件里是 4 次——后来新增
`supplyChainGraph` / `cancelTask` 两个出站调用时忘了同步。**断言的是过期数字，而不是它真正要守的性质。**

改为**结构性断言**：出站调用有几处，带内部凭据的 `header(...)` 就必须有几处（实测 4 = 4）。
这样以后新增出站调用若忘了带凭据会真的报错，而不是让人去改数字。加固套件 48/48 全绿。

#### D.11.5 遗留

- ②段需要补的 `ADMIN_ACTIONS` 条目已在代码注释里列明；
- 回滚 V13 会恢复"模板删不掉"的缺陷（回滚脚本头部已写明手工清理的子→父顺序）；
- 「换租户取数不串项目」仍只有单测证据（平台只有一个租户），要真机验需另造隔离租户——**待用户决定**。
---

### D.12 租户隔离真机验证 + 第 ② 段切片一（规则执行与结构化证据），2026-09-21

#### D.12.1 租户隔离真机验证（补上第 ① 段唯一只有单测证据的那条）

**做法**：平台已有**种子租户 2**（`SEED-T2`，含项目 id=2、1 条发现、1 次扫描），但它没有用户；
因此只**插入一个租户 2 的探针用户**（复用 admin 的口令哈希以便登录），验完删除。
**不动** tenant / workspace / project 这类既有数据（验后计数 2 / 1 / 13 与验前一致）。

| 检查 | 结果 |
|---|---|
| 租户 2 用户看资源列表 | 只看到自己的 1 个项目（id=2） |
| 租户 1 admin 看资源列表 | 12 个项目，**不含**租户 2 的 |
| **租户 2 用户读租户 1 的项目（id=50）** | **404「项目不存在」**（不泄漏） |
| **租户 2 用户读自己的项目（id=2）** | 200，且数字是**它自己的**：发现 1 条、组件 0 个（不是租户 1 的 53/13） |
| **反向：租户 1 admin 读租户 2 的项目** | **404**（双向隔离） |
| 未误伤 | 租户 1 admin 读自己的项目 → 200 |
| 清理 | 探针用户已删；租户/工作空间/项目计数未变 |

> 第 4 条是关键：它排除了"两边都返回同一份数据"这种**假通过**——如果接口不过滤租户，
> 租户 2 读自己的项目也会看到 53 条（或租户 1 读租户 2 的也能看到）。

#### D.12.2 第 ② 段切片一：规则执行端点 + 结构化证据（结掉 D.8 挂的账）

**内容**（Python 侧，Java 接线属下一轮）：

1. **结构化证据**：`AutoFillResult` 增加 `evidence_json`，12 条规则**逐条补齐**，
   形如 `{"type": "FINDING_LIST", "severity": "medium", "count": 51, "critical": 1, ...}`；
   `ItemResponse` 增加 `machine_evidence_json`（对应设计 §3.2 的列），由 `apply_autofill`
   与文本**在同一处**填充——守门用例 `test_规则_结论必带文本与结构化证据` 防漂移。
2. **`POST /api/internal/checklist/autofill`**：按负载传 `facts` + `items[{itemNo, autoRuleCode}]`，
   返回 `{filled, skipped[], responses[{itemNo, ruleCode, verdict, verdictLabel,
   machineReason, machineEvidence[]}], autoRulesStatus}`。
   - `verdict` 用**枚举名**（与 DB 列同值）、`verdictLabel` 给界面看；
   - 证据里的 `{projectId}` 占位由 `projectId` 替换（没给就原样保留，不猜）；
   - **规则判定"无数据不预填"记入 `skipped` 并注明原因**——那是正确行为，不是错误。

**真实数据验证**（9 条绑定从**库里**读出，Facts 取平台真实快照）：

| 检查 | 结果 |
|---|---|
| 预填 / 跳过 | **7 预填 / 2 跳过**（`B3-8`=R11、`C3-1`=R10 因人工确认事实未提供而跳过 —— 正确行为） |
| 结论一致性 | 与既有端到端**逐条一致**：`C2-1/C2-2/B2-6/C1-10` 不符合、`B3-6` 部分符合、`B3-7/C5-1` 符合 |
| 结构化证据 | 7 条全部非空，类型落在 `FINDING_LIST / COMPONENT_VULN / SBOM / GRAPH / LICENSE_EVAL / ASSET_LIST / FACT` |
| 占位替换 | `/api/license-policy/evaluate?projectId=50`、`/api/projects/50/supply-chain-graph` |
| **文本与证据同源** | `C2-1` 文本含 `51/53`，结构化 `count=51` —— 同一处产出 |
| 脏负载 | 未知规则码/未绑定条款/缺 itemNo/非对象 → 进 `skipped` 给可读原因；`facts` 缺失或非法 → **400** |

**测试**：新增 5 个用例（结构化证据守门、预填与跳过、占位替换、同源、脏负载）；
Python 全量 **1180 passed / 4 skipped / 0 failed**。

#### D.12.3 本切片明确未做（下一轮的第一件事）

- **Java 侧接线**：`ChecklistEngineClient.autofill(...)`、作业创建/绑定扫描、
  `checklist_response` 落库（`machine_verdict/machine_rule_code/machine_reason/machine_evidence_json`）；
- 填写与证据接口（`responses` GET/PUT/batch、`evidence` 上传）、状态机
  （submit/review/lock/reopen/冲突豁免）；
- `ADMIN_ACTIONS` 需要补的条目（版本发布/归档、复核/锁定/重开/豁免）已写在代码注释里；
- 合成与报告导出（③）。

> 扫描服务镜像已重建（新端点已在运行中的平台可用），避免下次 Java 调用又踩"改了代码没进镜像"的坑。

---

### D.13 第 ② 段切片二：作业 + 绑定扫描 + 自动回填落库，2026-09-21

**目标**：让 105 条条款真的在平台里拿到机器判定——即"结合技术检测"从**文件层**进到**平台层**。

#### D.13.1 交付

**Python（扩展上一轮建的端点）**
- `POST /internal/checklist/autofill` 的 `items[]` 增加 `manualVerdict`（枚举名或中文标签），
  返回增加 `manualVerdict / effectiveVerdict / effectiveVerdictLabel / conflict / conflictType / score`。
  **冲突消解与得分仍由 Python 算**（`resolve_response` + `VERDICT_SCORE`）——按 §D.9 的边界，
  Java 侧不实现第二份口径。脏判定值（如 `BADVALUE`）进 `skipped` 并给可读原因，不整批失败。

**Java（新增 3 个文件 + 2 处扩展）**

| 文件 | 内容 |
|---|---|
| `ChecklistAssessmentService` | 建作业（校验项目/版本归属 + 版本必须 RELEASED）、列表（含进度与冲突数）、详情、绑扫描（校验 `scan_task` 属于本租户且属该项目）、**自动回填落库**、逐条应答查询 |
| `ChecklistAssessmentController` | `POST /assessments`、`GET /assessments`、`GET /assessments/{id}`、`POST /assessments/{id}/scans`、`POST /assessments/{id}/autofill`、`GET /assessments/{id}/responses` |
| `ChecklistTemplateService.releaseVersion` + 控制器端点 | `POST /templates/versions/{id}/release`（建作业的前置条件；只有 DRAFT 且有条款才可发布） |
| `ChecklistEngineClient.autofill(...)` + 抽出的 `postJson` | 调引擎；4xx→400、网络/5xx 重试一次 |
| `AuditService` | 新增 4 个动作常量（`VERSION_RELEASE / ASSESSMENT_CREATE / SCAN_BIND / AUTOFILL_RUN`） |
| `AuthInterceptor.ADMIN_ACTIONS` | 补 `POST /api/checklist/templates/versions`（发布/归档） |

**两条硬约束（写进代码注释与实现）**：
1. **自动回填永不写 `verdict`（人工判定）**：SQL 的 `ON DUPLICATE KEY UPDATE` 里根本没有这一列；
2. **生效值/冲突/得分由引擎返回后原样落库**，Java 不算。

#### D.13.2 真机验证（全部通过）

| 环节 | 结果 |
|---|---|
| 判权 | USER 发布版本 → **403**，且**容器日志出现「管理员动作被拒」**（证明是拦截器先拦） |
| 发布 | `DRAFT → RELEASED`；重复发布 → 400；审计有 `CHECKLIST_VERSION_RELEASE` |
| 建作业 | `assessmentId=4 / itemTotal=105 / DRAFT`；不存在的版本 → **404** |
| 绑扫描 | `scanTaskId=38 isPrimary=true`；不存在的扫描 → **404** |
| 自动回填（首次） | **预填 5 / 跳过 4**，跳过的正是 `C1-10 / B2-6 / B3-8 / C3-1`（依赖人工确认事实的 R7/R9/R10/R11） |
| 库内核对 | 5 行应答；机器判定与规则逐条一致；**`verdict` 全为 `NOT_ASSESSED`**（回填不写人工值）；生效值=机器值；无冲突；`machine_reason` 与 `machine_evidence_json` 都落库；得分按口径（不符合 0 / 部分符合 1 / 符合 2） |
| 冲突 | 人工填 `CONFORM` 后再回填：`verdict=CONFORM`（**保留**）、机器 `NON_CONFORM`、生效 `NON_CONFORM`（取更严）、`conflict_flag=1`、`MACHINE_STRICTER`、`score=0.00`、冲突原因可读；其余 4 条不受影响 |
| 应答查询 | 105 条（全条款，未判定也在），C2-1 行带冲突与机器结论；未判定条款生效值 `NOT_ASSESSED` |
| 列表/详情 | 进度 `assessed=1/total=105`、`conflictCount=1`；详情含绑定扫描（`COMPLETED`）；不存在的作业 → 404 |
| 中文完整性 | `HEX(conflict_reason)` = `E69CBAE599A8…`（「机器…」真 UTF-8）；`machine_evidence_json` 是真 JSON 且 `projectId=50` 已替换 |
| 回归 | Java `mvn test` **162/162**；Python 全量 **1180 passed / 0 failed** |

#### D.13.3 验证逮到的两个真 bug（都由真机验证暴露，单测很难碰到）

**① `Map.getOrDefault` 的陷阱 → 500**
`humanVerdicts.getOrDefault(itemNo, "NOT_ASSESSED")`：条款还没有应答行时，map 里**键存在但值为 null**
（来自 `LEFT JOIN` 的 `null` 列），而 `getOrDefault` 只在**键不存在**时才返回默认值 → 返回 null → `.equals()` NPE。
修法：用显式的 `orDefault(x, "NOT_ASSESSED")`。**教训**：`getOrDefault` 不能当 null 兜底用。

**② `ADMIN_ACTIONS` 的路径前缀写错 → 规则成死代码**
我最初写 `POST /api/checklist/versions`，而实际路径是 `/api/checklist/templates/versions/{id}/release`
（控制器 `@RequestMapping("/api/checklist/templates")`）。
表现是"**403 有，但日志里没有「管理员动作被拒」**"——403 是**服务层**第二道校验挡下的。
**这正是双保险的价值**：拦截器规则失效时业务仍然安全；而"日志里没有"这个细节把死代码揪了出来。
修法：改前缀 + 单测里用**真实路径**（`/api/checklist/templates/versions/9/release`）断言。

#### D.13.4 已知缺口（下一切片的输入）

- **5 个人工确认事实没有录入接口**（`external_registry_only / has_alternative_analysis /
  audit_report_present / config_baseline_present / container_runs_as_root`）→ R7/R9/R10/R11
  目前**永远不预填**。需要：事实录入端点（或并入填写流），并把它们落进作业/项目级的存储。
- 未做：填写（`PUT /responses/{itemNo}`、`responses:batch`）、证据上传、状态机
  （submit/review/lock/reopen/冲突豁免 → 同时补 `ADMIN_ACTIONS`）、分页与筛选；
  以及 ③ 合成与报告导出。
- 平台留有一份可用作业：`assessmentId=4`（项目 50 / 版本 9 `RELEASED` / 已绑扫描 38 / 5 条机器判定 + 1 条冲突）。

---

### D.14 第 ② 段切片三：人工确认事实（自动回填 5 条 → 9 条），2026-09-21

#### D.14.1 交付

**V14 迁移**：新增 `checklist_manual_fact(assessment_id, fact_key, fact_value, confirmed_by, confirmed_at)`
+ 成对回滚（回滚**会丢确认数据**，与 V12 同类；脚本头部已写明）。

三条设计口径：
1. **行的存在 = 已确认；删掉行 = 回到"未确认"**——这是"取不到 ≠ 查了没有"的落库形式，
   而不是把未确认存成 `false`；
2. 写入接口里 **值为 `null` = 清除该确认**（评估人能撤销填错的确认），键不存在 = 不动该项；
3. 键走**白名单**（五个布尔 + `eol_components`），脏键直接 400，不静默入库。

**Java**：
- `ChecklistFactAssembler`：新增 `MANUAL_FACT_KEYS` / `EOL_COMPONENTS_KEY` 常量，`assemble(..., manualFacts)`
  重载**叠加**已确认事实（`manualBoolean` 未确认时返回 `null` 而不是 false）；
- `ChecklistAssessmentService`：`manualFacts(id)` / `putManualFacts(id, body)` + 值编码/解码；
  自动回填改为带人工事实组装 Facts；
- `ChecklistAssessmentController`：`GET|PUT /api/checklist/assessments/{id}/manual-facts`
  （USER 级动作，不进 `ADMIN_ACTIONS`）；
- `AuditService`：新增 `ACTION_CHECKLIST_MANUAL_FACT_SET`。

#### D.14.2 验证（真实平台，18 项通过 / 1 项暴露缺陷）

| 项 | 结果 |
|---|---|
| V14 | Flyway `14/1`；表存在；总表数 37 → **38** |
| 入参校验 | 白名单外键 → 400；值类型不对 → 400；空体 → 400；作业不存在 → 404 |
| **逐步点亮** | 未确认时 5 → 确认"仅用内网源" **6**（R7）→ 再确认"替代品分析" **7**（R9）→ 确认审计报告+基线+非 root **9**（R10/R11），**skipped 归零** |
| 判定正确性 | `C1-10=NON_CONFORM`、`B2-6=NON_CONFORM`、`C3-1=CONFORM`、`B3-8=CONFORM` |
| 读接口 | 返回 5 项，且**布尔是真布尔**（不是字符串），未确认的键不出现 |
| 清除语义 | 传 `null` → 库里**行被删除**（不是存 false）→ 再回填预填回落到 8 条 |
| 审计 | 有 `CHECKLIST_MANUAL_FACT_SET` |
| 回归 | Java `mvn test` **162/162** |

#### D.14.3 验证暴露的缺陷（**未修，列为下一切片第一项**）

**清除一项确认后，`checklist_response` 里上一次写入的机器判定会残留（stale）。**

复现：确认 `audit_report_present=true` → 回填 → `C3-1` 得到 `machine_verdict=CONFORM`；
再把它清成"未确认" → 回填 → 引擎正确地"不预填"（`C3-1` 进 `skipped`），
**但库里那一行仍是 `CONFORM`**。

为什么必须修：**这不是显示问题，是完整性风险**。③ 的合成会读 `checklist_response`，
于是一份"当时依据已不存在"的机器判定会进入报告结论——而本模块的全部价值就是"报告要能复核"。
"未确认就不预填"这条红线，在**首次**回填时成立，在**撤销确认后**被残留数据破坏。

**建议修法（口径上最干净的那个）**：
`POST /internal/checklist/autofill` 改为**对每个入参条款都返回一行**
（规则没命中时 `machineVerdict=null`，但 `effectiveVerdict/conflict/score` 仍由 Python 按人工判定算），
Java 侧据此把"未命中"的行**清空 `machine_*`**（并把生效值回落到人工判定）。
这样 `score` 仍在 Python 侧算（不在 Java 重写口径），且"清空"与"写入"走同一条返回值通路。

> 之所以不在本切片顺手改：它会改动刚验证过的端点响应形状与 5 个既有用例，
> 在当前会话末端仓促改容易把已验证的部分弄坏；更重要的是**要先确认修法**（上面这条）再动手。

---

### D.15 修复 stale 机器判定（②切片三的缺陷闭环），2026-09-21

#### D.15.1 修法（与用户确认的方案一致）

`POST /internal/checklist/autofill` 改为**对每个入参条款都返回一行**：
规则没命中时 `prefilled=false / verdict=null / machineEvidence=[]`，但
**`effectiveVerdict / conflict / score` 仍由 Python 按人工判定算出**（口径不搬到 Java）。

Java 侧据此分支：
- `prefilled=true` → 与原来一样 upsert `machine_* + effective + conflict + score`；
- `prefilled=false` → **清空 `machine_*`**，并把生效值回落到引擎算出的值、清冲突标记、写回 `score`；
- **该条款没有任何已知信息（既没命中规则、也没有人工判定）时不建行**——没有信息可写。

响应新增 `cleared`（本次清空了几行）便于核对与审计。

#### D.15.2 验证（两个脚本都全绿）

| 检查 | 结果 |
|---|---|
| 缺陷复现→修复 | 确认"有审计报告"→回填→`C3-1 = CONFORM`；清除该确认→回填→**`C3-1` 的 `machine_verdict` 变为 `NULL`**（修复前残留 `CONFORM`） |
| 回填计数回落 | 9 → 8（`C3-1` 不再预填） |
| 恢复确认 | 打回确认后回到 9 条 |
| 逐步点亮 | 起始无确认 5 → 6（R7）→ 7（R9）→ 9（R10/R11） |
| 未改坏既有行为 | 作业/绑扫描/回填/冲突/应答查询那套脚本**全部通过**（5 行应答、1 条冲突、得分口径不变） |
| 回归 | Java `mvn test` **162/162** |

#### D.15.3 顺带修的测试卫生问题

两个验证脚本原先**不幂等**：跑第二遍时会因为"上一遍留下的确认/已发布版本"而失败
（表现是"未确认时预填 5 条 — 9"、"发布成功 — 400 当前状态 RELEASED"）。
已在脚本开头加**前置重置**（清空该作业的确认 / 版本回 DRAFT / 清作业与应答），
它们现在可以反复运行——否则"验证脚本自己不可重复"会慢慢变成没人再跑它。

#### D.15.4 下一步

按既定顺序：**② 填写接口**（`PUT /assessments/{id}/responses/{itemNo}`、`responses:batch`，
USER 级；落实"留空 = 未评估"与"写人工判定后立即重算生效值/冲突"）→
**③ 合成与报告导出**（`summary` 落库 + docx 渲染走扫描服务 + `report` 行 + 下载）。

> 平台现有可用数据：作业 `id=6`（项目 50 / 版本已发布 / 绑定扫描 38）、
> 9 条机器判定、5 项人工确认；③ 可以直接在它上面验合成与导出。

---

### D.16 第 ② 段切片四：填写接口（`PUT /responses/{itemNo}` + `:batch`），2026-09-21

#### D.16.1 交付

**Python**：新增 **`POST /internal/checklist/resolve`**——**纯口径端点**（不跑规则、不碰事实），
只做冲突消解与计分。
> 为什么必须单开一个：105 条里**绝大多数条款没有绑定规则**（制度类永不绑定），
> 填写时同样要当场算出生效值与得分；复用 `/autofill` 会因为"未绑定规则"把它们跳过。

**Java**：
- `ChecklistEngineClient.resolve(items)`（复用 `postJson`）；
- `ChecklistAssessmentService.saveResponse(...)` / `saveResponses(...)`（批量**部分成功**语义，
  上限 200 条）+ `parseVerdict` + `resolveOne`；
- `ChecklistAssessmentController`：`PUT /assessments/{id}/responses/{itemNo}`、
  `POST /assessments/{id}/responses:batch`（均为 **USER 级**，不进 `ADMIN_ACTIONS`）；
- `AuditService`：`ACTION_CHECKLIST_RESPONSE_SAVE` / `ACTION_CHECKLIST_RESPONSE_BATCH`。

#### D.16.2 两条要点的落实方式（用户点名要求的）

**① 留空 = 未评估，绝不写成"不符合"**
`parseVerdict` 对空值一律返回 `NOT_ASSESSED`；写库时只动人工列
（`verdict / situation_note / responder / responded_at`），**不碰 machine_* 与 effective_***。
验证：留空提交后接口返回 `NOT_ASSESSED`、**库里也是 `NOT_ASSESSED`**、`score` 为空（不进分母）。

**② 写人工判定后当场重算生效值与冲突，但口径不在 Java 重写**
`saveResponse` 写完人工列后调 `resolveOne` → 把（人工判定 + 库里已有的机器判定）发给
`/resolve` → 拿回 `effectiveVerdict / conflict / conflictType / score` 写回。
Java 里没有任何"取更严"或"2/1/0 计分"的逻辑——那是 Python 侧 `resolve_response` + `VERDICT_SCORE`。

#### D.16.3 验证（真机，全部通过；两个前序脚本复跑无回归）

| 组 | 检查 | 结果 |
|---|---|---|
| A | 留空提交 → 生效值 `NOT_ASSESSED`；库里 `NOT_ASSESSED`（**不是 NON_CONFORM**）；`score` 为空；情况说明落库（`CHAR_LENGTH=6` 且首字节 `E8` = 真 UTF-8） | 全过 |
| B | **无绑定规则**的条款（A1-1）也能算：生效值 = 人工判定、得分按口径（部分符合 = 1）、无冲突 | 全过 |
| C | C2-1 先由回填得到机器 `NON_CONFORM`，再填人工 `CONFORM` → **当场**生效值 `NON_CONFORM`（取更严）、`conflict=true`、`MACHINE_STRICTER`、`score=0`、冲突原因有可读文本；人工判定未被覆盖 | 全过 |
| D | 非法判定 → 400 且**列出允许值**；条款不存在 → 404；批量 → `saved=2 / failed=2` 且失败项带可读原因；批量成功后生效值已算好 | 全过 |
| E | 应答查询能看到填写结果（未评估 + 情况说明、冲突标记）；审计有填写动作 | 全过 |
| 回归 | Java `mvn test` **162/162**；上一轮的作业/回填脚本与人工事实脚本**复跑全部通过** | 全过 |

顺带修掉我自己测试脚本里的两个坑（都不是产品缺陷）：
1. 冲突用例的**前置被自己破坏**——重置时把 C2-1 的机器判定一起删了，于是"冲突"自然测不出来；
   改为**先跑一次回填制造机器判定**再写人工判定；
2. 断言里用中文字面量比对（`mysql -e` 走管道时编码不可靠）→ 改成 ASCII/HEX 断言
   （`CHAR_LENGTH` + `LEFT(HEX(...))`）。

#### D.16.4 ③ 尚未开工（下一轮）

按用户定的顺序，③ = **合成与报告导出**。实现清单已经清楚：

| 侧 | 内容 |
|---|---|
| Python | `POST /internal/checklist/summarize`（输入条款+应答+事实 → 返回 `ScoreSummary`：模块得分/覆盖率/否决门/成熟度/结论/材料缺口；模块可从 `itemNo` 前缀推导，不新增列）；`POST /internal/checklist/render`（输入同上+blocks+params → 返回 docx 字节） |
| Java | `POST /assessments/{id}/summary:recompute`（落 `checklist_assessment_summary` 全部列 + `payload_hash`）、`GET /assessments/{id}/summary`（**优先读快照**；扫描服务不可用时不静默给旧值）、`GET /assessments/{id}/missing-materials`、`POST /assessments/{id}/report`（docx 落 MinIO + 登记 `report` 行，`assessment_id` 关联）、`GET /assessments/{id}/report/download` |

**本轮没做 ③ 的原因**：② 要做到"完成并验证"（含真机端到端），预算用在了这里；
而 ③ 的渲染链路（MinIO 往返 + `report` 行登记 + 下载）本身就是一整段。
不把 ③ 做一半交上去——半成品比没做更糟（列在 `pom` 里但不可用的端点会误导后续）。

> 平台现有可用数据：作业（项目 50 / 版本已发布 / 绑定扫描 38）、9 条机器判定、5 项人工确认，
> 以及本次验证写入的若干条人工判定（含 1 条 `MACHINE_STRICTER` 冲突）——③ 可直接在它上面验合成与导出。

---

### D.17 第 ③ 段（合成与报告导出）开工记录：侦察结论与计划

**状态：未写代码**（本会话预算用于把 ② 做到"完成并验证"）。本段先记录开工前必须确认的两件事，
避免下一轮动手时踩坑。

#### D.17.1 侦察结论：`report` 表的实际结构与登记约束

```
report : id, scan_task_id, business_task_id(varchar 80), name(varchar 255),
         format(varchar 32), object_key(varchar 500), created_at, assessment_id
```

- **没有 `tenant_id`** → 报告行的租户归属必须经 `assessment_id → checklist_assessment.tenant_id`
  （或 `scan_task_id`）二次校验，不能直接按租户过滤 report 表；
- **`business_task_id` 是 NOT NULL**（与本模块设计时记录的一致，见附录 D.6 的约束 #2）→
  检查表报告约定写 **`chk:{assessmentId}`**，这条约定在 ③ 的 INSERT 里必须落实；
- `format` 写 `docx`；`object_key` 是 MinIO 键（建议 `checklist-reports/{tenantId}/{assessmentId}/{ts}.docx`，
  便于按作业归档与清理）；
- 既有 `ReportService` **没有** INSERT（报告行原本由扫描回调创建）→ ③ 自己登记，
  但要复用它的 `openDownload` 做下载（流式 + 租户校验），不要另写一套下载。

#### D.17.2 ③ 的实现清单（与 §D.16.4 一致，已可直接执行）

| 侧 | 端点/内容 | 要点 |
|---|---|---|
| Python | `POST /internal/checklist/summarize` | 输入条款+应答+事实 → 返回 `ScoreSummary`；**模块由 `itemNo` 前缀推导**（V12 无 module 列，只在一处推导）；返回 `engineVersion` 与 `payloadHash`（供"同输入同输出"复核） |
| Python | `POST /internal/checklist/render` | 输入同上 + `blocks` + `params` → **返回 docx 字节**；`strict` 默认 true（缺章节数据就 400 并列出缺哪些根键，不产半成品）；校验警告数走响应头 |
| Java | `POST /assessments/{id}/summary:recompute` | 落 `checklist_assessment_summary` 全列（含 `payload_hash` / `engine_version`） |
| Java | `GET /assessments/{id}/summary` | **优先读落库快照**；扫描服务不可用时**不静默给旧值**（设计 §D.9 的降级策略） |
| Java | `GET /assessments/{id}/missing-materials` | 材料缺口（未评估条款按域/一级/二级分组） |
| Java | `POST /assessments/{id}/report` | 调 render 拿 docx → 落 MinIO → 登记 `report` 行（`assessment_id` + `business_task_id='chk:{id}'`）→ 审计 `CHECKLIST_REPORT_EXPORT` |
| Java | `GET /assessments/{id}/report/download` | 复用 `ReportService.openDownload`（流式 + 租户校验） |

#### D.17.3 验收点（用户指定）：合成结果与已发布报告**逐项对齐**

**怎么做才有意义**：平台当前那个作业只填了少量条款（覆盖率极低），拿它去比"已发布报告的得分"
是没有意义的。真正的对齐验证应当**喂同一套输入**给平台的合成路径，再与已发布 v2.0 报告逐项比对：

- 输入：真实 105 条条款（`checklist_item`）+ 已发布报告用的那套逐条判定 + 真实事实快照；
- 期望（来自 v2.0 报告的实际数字，已在 E2E 中记录）：
  `合计 52/210 = 24.8%`，模块 **A1 37.5 / A2 3.8 / A3 10.0 / A4 25.0 / B1 10.0 / B2 14.3 /
  B3 66.7 / B4 25.0 / B5 25.0 / C1 41.7 / C2 0.0 / C3 50.0 / C4 25.0 / C5 50.0**，
  7 项否决门"不通过"、结论"不达标"；
- 逐项断言：模块得分率、可判条数、合计、覆盖率、否决门 7 项、结论——**任一项不一致即失败**。

这条对齐一旦通过，就说明"平台里的合成"与"已发布报告的口径"是同一份实现（不是两套算法凑出相近数字）。

---

### D.18 ③ 第一步：Python `summarize` + 与已发布报告**逐项对齐**（通过）

#### D.18.1 交付

`POST /internal/checklist/summarize`——输入条款（含人工/机器判定）+ 事实快照，返回
`{engineVersion, payloadHash, overall, modules[], groups{}, counts{}, coverage,
conflictCount, gates[], vetoPassed, grade, gradeReason, conclusion, missingMaterials[]}`。

两个设计点：
- **模块由条款号前缀推导**（`C2-1` → `C2`）且**只在一处推导**：V12 的 `checklist_item` 没有
  `module` 列，而报告按模块分组，不能让调用方各自拼；
- 同文件新增 `_engine_inputs` / `_facts_from_payload` / `_summary_json` / `_payload_hash`，
  其中 `_engine_inputs` 由 summarize 与（下一步的）render **共用**，避免两处各装配一遍。
  `payloadHash` 是输入指纹（条款+生效判定+事实的规范化哈希），供"同输入同输出"事后复核。

#### D.18.2 验收：与已发布 v2.0 报告逐项一致

做法（验证的是**真实链路**，不是常量比对）：真实 105 条条款 → 调 `/autofill` 拿真实机器判定
（9 条绑定条款 + 真实事实，预填 7 / 跳过 2）→ 连同 v1.3 的人工判定喂给 `/summarize` → 逐项比对。

| 项 | 期望（v2.0 报告） | 实际 | 结果 |
|---|---|---|---|
| 合计 | 52/210 = 24.8% | 52/210 = 24.8% | ✓ |
| A1 / A2 / A3 / A4 | 37.5 / 3.8 / 10.0 / 25.0 | 同 | ✓ |
| B1 / B2 / B3 / B4 / B5 | 10.0 / 14.3 / 66.7 / 25.0 / 25.0 | 同 | ✓ |
| C1 / C2 / C3 / C4 / C5 | 41.7 / 0.0 / 50.0 / 25.0 / 50.0 | 同 | ✓ |
| 模块数 / 可判条数 | 14 个、逐模块 total 一致 | 同 | ✓ |
| 覆盖率 | 105/105 = 100% | 同 | ✓ |
| 否决门 / 结论 | 7 项不通过 / 不达标 | 同 | ✓ |
| 冲突 | 3 项（C2-1 实测更严；B3-7、C5-1 人工更严） | 3 | ✓ |
| 判定分布 | 符合 6 / 部分符合 40 / 不符合 59 | 同 | ✓ |

**结论：平台里的合成与已发布报告是同一份实现**（不是两套算法凑出相近数字）——
这正是 ③ 存在的意义（合成与报告都走同一口径，不再靠脚本产报告）。

#### D.18.3 下一步（③ 剩余）

1. Python `render`（+ `blocks` / `params` → docx 字节；缺章节数据时 400 并列出缺哪些根键）；
2. Java `summary:recompute`（落 `checklist_assessment_summary` 全列 + `payload_hash`）、
   `GET summary`（优先读快照，扫描服务不可用时不静默给旧值）、`GET missing-materials`；
3. Java 报告生成与下载：调 render → docx 落 MinIO（`checklist-reports/{tenantId}/{assessmentId}/{ts}.docx`）
   → 登记 `report` 行（`business_task_id='chk:{assessmentId}'`，`assessment_id` 关联）
   → 下载复用 `ReportService.openDownload`。

---

### D.19 ③ 第二步：Python `render`（通过）；Java 两步未做

#### D.19.1 交付与验证

`POST /internal/checklist/render`：输入条款+判定+事实 + `blocks` + `params` + `strict`，
**返回 docx 字节流**（MIME 正确），响应头 `X-Report-Validation-Warnings` 给出校验告警条数。

| 检查 | 结果 |
|---|---|
| 缺章节数据（不传 blocks）| **400**，且提示里**逐条列出缺哪些根键**（`standards / products / methods / t5 / t6 / t7 / t28 / t36`）——不产半成品 |
| 带章节数据 | **31,562 字节** docx；MIME 正确；告警 0 条 |
| 结构 | **51 张表**、**0 个残留占位符**、承载 105 条条款 |
| 口径 | 报告里出现 **24.8% / 不达标**（与 v2.0 报告一致）；冲突呈现（"以更严者为准"）保留 |

产出：[软件供应链安全风险评估报告_平台渲染_v3.0.docx](../outputs/软件供应链安全风险评估报告_平台渲染_v3.0.docx)

> 这一步的实际意义：**报告从此由平台链路产出**（Java 调扫描服务渲染），
> 而不是像 v1.1~v2.0 那几版靠离线脚本 `fill_report_*.py` 生成。
> 口径与已发布报告逐项一致（§D.18 已证），因此这是"同一份口径"的延续而不是新算法。

#### D.19.2 未完成的两步（③ 剩余）

本轮预算用在了 ③ 的前两步（summarize 对齐 + render），Java 侧两步未开工——**没有写一半的代码**，
代码仓保持编译通过、测试全绿：

1. **Java summary**：`POST /assessments/{id}/summary:recompute`（落 `checklist_assessment_summary` 全列，
   含 `engine_version` / `payload_hash`）、`GET /assessments/{id}/summary`（**优先读快照**；
   扫描服务不可用时不静默给旧值）、`GET /assessments/{id}/missing-materials`；
2. **Java 报告生成与下载**：调 `/render` → docx 落 MinIO
   （`checklist-reports/{tenantId}/{assessmentId}/{ts}.docx`）→ 登记 `report` 行
   （`business_task_id='chk:{assessmentId}'`、`assessment_id` 关联）→ 下载**复用
   `ReportService.openDownload`**（流式 + 租户校验）。

两份验收脚本与产出都在 `.agents/runs/.../work/` 与 `outputs/`，下一轮可直接复用
（`verify_segment3_summarize.py` 的对齐断言、`verify_segment3_render.py` 的渲染断言）。

---

### D.20 ③ 完成：Java summary 落库/读取 + 报告生成/下载

#### D.20.1 交付

**Java 服务层**（`ChecklistAssessmentService` + 引擎客户端 + 审计动作）：
- `recomputeSummary`：装配输入（条款+判定 + 事实，含人工确认项）→ 调 `/summarize` → 落
  `checklist_assessment_summary` **全 21 列**（含 `engine_version` / `payload_hash` / `computed_at`），
  一作业一行靠 `uk_summary_assessment` upsert；
- `summarySnapshot`：**只读快照**；没有快照时明确回 400「尚未合成：请先调用 POST /summary:recompute」
  —— 不做"没快照就实时算"，否则调用方分不清"报告口径"与"此刻的临时数"（§D.9 降级策略）；
- `missingMaterials`：**实时算**（它随填写进度变化，只是提示清单，不承担报告口径）；
- `generateReport`：调 `/render` 拿 docx → 落 MinIO（`checklist-reports/{tenantId}/{assessmentId}/{ts}.docx`）
  → 登记 `report` 行（`business_task_id='chk:{assessmentId}'`、`format='docx'`、`assessment_id` 关联）；
- `latestReportId` + 下载：**复用 `ReportService.openDownload`**（流式 + 租户校验，不另写一套）。
- 控制器 5 个端点：`POST /{id}/summary:recompute`、`GET /{id}/summary`、
  `GET /{id}/missing-materials`、`POST /{id}/report`、`GET /{id}/report/download`。

#### D.20.2 真机验证（链路全通）

| 组 | 检查 | 结果 |
|---|---|---|
| A | 未合成时读快照 → **400**「尚未合成…」（不给旧值）；材料缺口未合成也能看（实时算，> 50 项） | ✓ |
| B | 重算成功：`engineVersion=checklist-engine-1.0`、`payloadHash` 64 位；`judged=9` 与库内应答数一致；审计有 `SUMMARY_RECOMPUTE`；**快照落库**（`105|9|d633c62f848b|…`）；`GET summary` 的 `persisted=true` 且数字/指纹与引擎一致 | ✓ |
| C | **缺章节数据 → 400**，且原因逐条列出缺失根键（`signers/standards/products/methods/...`）；**没有留下报告行** | ✓ |
| D | 报告生成成功：`40,044 字节`、对象键 `checklist-reports/1/7/…docx`；`report` 行 `chk:7\|docx`；审计有 `REPORT_EXPORT`；**下载 200、40,044 字节、51 张表、0 残留占位符** | ✓（除下条） |

#### D.20.3 两个遗留（都不影响功能，但记录在案）

1. **下载响应的 `Content-Type` 是 `application/octet-stream`**，不是 docx MIME。
   下载本身完全正常（字节数、表数、占位符都对，且 `Content-Disposition` 带 `.docx` 文件名），
   所以浏览器另存为仍是 docx；但要查一眼 `ReportService.mediaType(...)` 的判定条件
   （它对报告行的 `format`/`name` 做了什么匹配），必要时按检查表报告命名约定对齐。
2. **验证脚本里我自己的期望值写错了**一处：低覆盖率下引擎给的是
   `grade=不予评级` + `conclusion=不达标`（报告里以"□ 基本达标 — 不予评级：覆盖率 … < 90%"呈现），
   而我在脚本里断言成结论字符串等于"不予评级"。**是断言错，不是行为错**——行为与设计
   "覆盖率 < 0.9 只给不予评级"一致。

#### D.20.4 ③ 至此收口

- Python：`summarize`（并已与已发布报告**逐项对齐**，§D.18）、`render`（§D.19）——完成；
- Java：summary 落库/读取、材料缺口、报告生成、下载——完成；
- 报告链路已从"离线脚本产报告"变为"平台链路产报告"，且口径与已发布报告同源。

> 遗留（不属于 ③）：模板版本归档、作业状态机（submit/review/lock/reopen/冲突豁免）
> 与对应 `ADMIN_ACTIONS` 条目、前端 4 个页面；以及 §D.20.3 的两条。


---

## §D.21 与 GitHub 远端合并（2026-09-22）

**执行顺序**：提交本地改动（3 个 Conventional Commits）→ 合并 `origin/master`（远端最新 `7a62f02c`）→ 全量回归 → 重建镜像并冒烟。

### 结果

| 项目 | 结果 |
|---|---|
| 合并提交 | `ebcaace4`（**本地，未推送**；连同前置提交共 5 个待推） |
| 冲突文件 | 仅 2 个：`web/src/App.jsx`、`web/src/components/Layout.jsx`（`FindingService.java` 自动合并成功） |
| 合并带入的 Java 改动 | **无**（`git diff fd661295..ebcaace4 -- spring-api` 为空） |
| 远端独有提交 | 3 个：`469661d4` supply-tools 引擎 / `212b5018` 规则库更新中心 / `7a62f02c` mock 数据与依赖锁 |
| Python 回归 | **1181 passed / 4 skipped / 0 failed** |
| Java 回归 | **162/162，BUILD SUCCESS** |
| 前端回归 | **22 文件 / 164 测试全过**；`vite build` ✓（在按合并后 lock 重装的干净依赖树上复验） |
| 镜像 | `opensca-scanner:latest`、`opensca-spring-api:latest` 重建成功 |
| 平台冒烟 | web 200 · `/api/health`（两侧）ok · 登录 ok · 检查表模板 1 个 / 作业 2 个可达 · Flyway **V15/V14/V13 全 success** · `jelly 0.1.0` 容器内可执行 · 产物含 `checklist/assessments` 与 `supply-tools` |

### 四个踩坑（下次直接照做）

1. **整文件级冲突的真实差异可能只有几行** —— `core.autocrlf=true` 把行尾符差异放大成"全文冲突"（`<<<` 在第 1 行、`>>>` 在第 811 行）。处置：`git checkout --theirs` 取上游版作底，再**按语义重新贴回自己的新增**（本次为 App.jsx 的 3 条懒加载 + 3 条路由、Layout.jsx 的 2 条菜单项），不要逐行解冲突。
2. **`docker compose build api` 挂在 `jelly --version`（exit 127）** —— 根因：远端 `212b5018` 新增 `docker/cli/jelly-wrapper.py`，其 shebang 被 autocrlf 写成 `#!/usr/bin/env python3\r`，内核去找名为 `python3\r` 的解释器 → ENOENT → 127。证据：工作区 2295B = blob 2231B + 64 个 CR（64 行全 CRLF）；仓库无 `.gitattributes`，`core.autocrlf=true`。**本地修法**：把该文件内容还原成 LF（字节等于 blob，`git diff` 为空），重建即过。
   - 该修法**不持久**：`git checkout` / 重新克隆会写回 CRLF，构建会再次失败；且因 autocrlf 归一化，`git status` 会持续把它标为已改动。
   - **建议的持久修法（未执行，待确认）**：仓库加 `.gitattributes` 写 `docker/cli/*.py text eol=lf`，或本仓库设 `core.autocrlf=false`。
3. **`docker compose up -d` 不会重建 `spring-api`** —— 需 `docker compose up -d --force-recreate spring-api`。另：`web` 是 stock nginx + `./web/dist` 只读挂载，`vite build` 后即生效，**无需重建 web 镜像**。
4. **`npm ci` 直接失败（ERESOLVE）** —— 远端那次"依赖锁更新"重写了 `package-lock.json`（5086 增 / 5086 删），`package.json` 实际**零差异**，但锁里引出 peer 冲突：`@types/react@19.2.17` ↔ `@mui/icons-material@5.15.0`（peer 要求 `^17||^18`）。用 `npm ci --legacy-peer-deps` 通过（干净重装 266 包，测试与构建全过）。
5. **`/openapi.json`、`/v3/api-docs` 返回 404** —— 新版未暴露 springdoc，端点清单改从源码与测试侧核对（`/api/health` 才是两侧统一的健康路径）。

### 未决事项

- 5 个本地提交是否推送到 `origin/master`（含本次合并）。
- 是否按第 2 条加 `.gitattributes`（持久修复 CRLF 造成的构建中断与假冲突）。
- 检查表模板列表 DTO 未含 `version` 字段（列表返回 `code`/`status`，版本号需从详情或 versions 子接口取）—— 待与前端展示需求对齐后决定。


---

## §D.22 三项收尾：CRLF 持久修复 / 版本号可见 / 推送远端（2026-09-22）

### 1. CRLF 持久修复（提交 `9a8bc0a4`）

新增仓库级 `.gitattributes`：

```
docker/cli/*.py text eol=lf
```

**为什么只限定这一条**：Dockerfile 把 `docker/cli/*.py` COPY 进镜像后直接当可执行文件跑（`chmod +x /usr/local/bin/jelly && jelly --version`）。Windows + `core.autocrlf=true` 会把 shebang 写成 `#!/usr/bin/env python3\r` → 内核找 `python3\r` → ENOENT → `docker build` exit 127，而同一提交在别人机器上却构建成功。不做全仓 renormalize，避免大面积 diff。

**验证**：`git check-attr text eol -- docker/cli/jelly-wrapper.py` → `text: set` / `eol: lf`；工作区 2231B = blob 2231B；此前那个"假已改动"标记消失，工作区转干净。

### 2. 版本号在界面上可见（提交 `b8a9bd90`）

**先纠正一处此前的误判**：§D.21 里说"模板列表 DTO 缺 version 字段"是**错的**——`GET /api/checklist/templates` 一直返回 `latestVersion{versionId,versionNo,status,itemCount,releasedBy,releasedAt}`，当时冒烟脚本读的是 `version` 这个不存在的键，才误报成缺失。

**真正的缺口在作业侧**：`GET /api/checklist/assessments` 与 `/{id}` 只返回 `templateVersionId`（界面显示成 `#9`），所以"这是哪一版检查表"必须自己再去查一遍。

改法：

| 层 | 改动 |
|---|---|
| Java | 两处查询 `LEFT JOIN checklist_template_version` 带出 `version_no` → `templateVersionNo`；`AssessmentRow` 加一字段（构造点只有 1 处）；版本行缺失时为 0，前端退回裸 ID，**不编造版本号** |
| 作业中心 | 「模板版本」列 `#9` → `v1` |
| 作业详情 | 头部 chip `模板版本 #9` → `模板版本 v1` |
| 模板中心 | 新增「已有模板与版本」卡片：模板编码/名称/领域、最新版本（vN + 版本 ID）、条款数、版本状态与发布人；入库与发布后自动刷新 |

**验证**：Java 162/162 ✓；前端 165/165 ✓（新增 1 个用例）；`vite build` ✓；镜像重建 + `--force-recreate` 后真机返回 `templateVersionNo: 1`（列表与详情都有 ✓），产物含新卡片文案 ✓。

### 3. 推送（提交至此全部同步）

`origin/master` 由 `7a62f02c` 推进到 `b8a9bd90`，共 7 个提交：合并 1 + 检查表三件套 3 + clamp 修复 1 + `.gitattributes` 1 + 版本号可见 1。推送后 `fetch` 复核：落后 0 / 领先 0 ✓。

### 复用提示

- 推送前先 `git fetch` 看远端有没有新提交（用户另有一台机器在同一仓库活跃提交）。
- 非交互推送：`GIT_TERMINAL_PROMPT=0` + `GCM_INTERACTIVE=never` + `-c credential.interactive=false`，避免卡在授权弹窗。
- PowerShell 里 `git commit -F -` 的 heredoc 用法不可用（那是 bash 语法），改写成消息文件 + `git commit -F <file>`。


---

## §D.23 去掉"民航领域版"领域标签：检查表按通用表对待（2026-09-22）

**诉求**：这张检查表是通用的，不是针对某一个领域的，"民航领域版"字样要拿掉。

**改动（唯一真相在数据库，代码只改默认值）**

| 位置 | 改动 |
|---|---|
| DB `checklist_template` id=9 | `name` 由「供应链安全检查表（民航领域版）」→「供应链安全检查表」；`domain_label` 由「民航」→ `''`（通用） |
| `ChecklistTemplateCenter.jsx` | 领域标签默认值 `'民航'` → `''`，输入框加占位「通用（可留空）」 |
| `checklist_import_map.yaml` | `applies_to: 供应链安全检查表（民航领域版，105 条）` → `供应链安全检查表（105 条）`（纯文档元数据，无代码读取） |
| `ChecklistPages.test.jsx` | mock 同步为通用名称/空领域 |

**刻意不动的地方**（动了就是把溯源信息抹掉）

- 导入映射表里的术语替换条目（`民航领域各级单位` → `本单位` 等）：**正是**把原表去领域化的机制，必须保留。
- Python 测试里的"民航领域…"样例文本：那是**输入侧**原文，用来证明去领域化真的生效，且 `content_raw` 保留原文以便追溯。
- 源文档文件名（`民航领域供应链安全检查规范.docx`）：它确实是民航那份原文，改文件名会破坏"这版检查表从哪来"的可追溯性。
- `checklist_template_version.version_note` 里的上传文件名：同上，是出处记录。

**验证**：用 UTF-8 十六进制字面量改库（避免中文经 shell/客户端转码），更新前后用 `HEX()` 比对确认；`GET /api/checklist/templates` 返回 `name=供应链安全检查表`、`domainLabel=""`；源码全仓 `民航领域版` 残留 0 处；前端 165/165、`vite build` ✓。

**注意**：已经生成过的旧报告不会追溯改名（报告内容由章节数据与条款快照决定，不引用模板行名称）——重新生成即为新名称。


---

## §D.24 A+B 落地：修掉清单错位 + 有正文的工具各自入口（2026-09-22）

详见清单页与 `constants/toolInventory.js` 的 `inventoryIssues()`。要点：

**A. 显示不一致：warn 10 → 0**

- 来源串统一（Python）：`provenance-builtin`→`provenance`、`iast-builtin`→`iast`、`fuzzing-builtin`→`fuzzing`、`code_clone`→`code-clone`；`ai_malicious` 补显式 `source`（不写会被 `findingSource` 兜底成 `ai`，因为 `AI_MALICIOUS` 在下划线处被切断）。
- 分块补齐（前端 `ENGINE_SOURCES` 15→19）：`guarddog`、`ai_malicious`、`nuclei`、`zap`。
- 清单按证据修正：`container` 的产出方是 rule_id `CONTAINER-CONFIG-001`；`firmware` 的 `jar_maven` 等是**组件来源**不是 finding 来源；`opensca` 不标注来源属设计如此（加 `expectsPanel:false` 声明）。
- 新增「Pipeline 规则来源」条目：`cn/source/version/license/malicious`（rule_id 前缀）与恶意包库的 `PyPI/npm/Maven`——不进分块是现状，已显式声明待产品决定。

**B. 有正文的工具各自入口**

- `constants/toolOps.js`：系统设置里那 12 条运维正文（来源/在线更新/离线包）抽出来共用，`SystemSetting.jsx` 868→567 行，不抄第二份。
- `/tools/:toolKey` 单工具正文页 + 导航 7 个子入口：Trivy / Semgrep / OSV / 代码克隆 / DAST / zizmor / 内置规则。
- `secret`、`firmware` 的正文并入「内置规则引擎」条目 → 不单开入口（清单里用 `docsVia` 显式声明，避免挂出空页）。
- key 历史差异用别名解析：`osv→osvscanner`、`slsa→provenance`、`builtin→builtin-rules`。

**验证**：Python 1181 ✓ · 前端 26 文件 178 测试 ✓ · `vite build` ✓ · `api` 镜像重建后容器内源码已是新来源串（残留旧串只在构建上下文带进的 `.pyc`，运行时会重编译）。库内真实来源分布只有 trivy / osv-scanner / semgrep / secret-builtin——**说明修掉的是尚未触发的潜在错位**，不是已出错的数据。

**一个过程教训**：`StrReplaceFile` 的 search/replace 若在末尾多写/少写换行，会把相邻两行**粘成一行**（本次把 `Layout.jsx` 两条 import 粘一起导致解析失败）。改完 import 附近的行要顺手看一眼解析结果。


---

## §D.25 合并两个工具分组：一组 + 一页（2026-09-22）

**依据（先算后做）**：「引擎与工具总览」7 项与「供应链安全工具」5 项**零重叠**，并集 12 个 = 正好是"有正文"的工具数（差一个别名 `slsa`↔`provenance`）。所以两个父节点纯属两轮实现的叠加，没有语义区别。

**做法**

| 层 | 改动 |
|---|---|
| 导航 | 一个父节点「工具与引擎」+ 12 子项（= 清单里挂 `/tools/<key>` 的项） |
| 页面 | 新增 `pages/ToolDetail.jsx`：单工具页三段——**身份**（清单）/ **能力**（能力卡正文）/ **运维**（来源·在线更新·离线包），有哪段显示哪段 |
| 数据 | 5 张能力卡正文抽到 `constants/toolCapabilities.jsx`（沿用抽 `toolOps.js` 的手法：脚本抽取 + 页面别名导入，原页面代码零改动） |
| 清理 | `SupplyChainTools.jsx` 清掉已迁走的单工具聚焦模式（→ 约 230 行），回到纯 5 卡总览 |
| 兼容 | `/supply-tools/<key>` → `/tools/<key>`（`LegacyToolRedirect`）；总览页加「查看 5 项平台能力总览」入口，避免那个页面失去入口 |

**踩坑（又一次被渲染测试抓到）**：脚本抽取 `STATUS` 常量时，它引用的 7 个图标没有跟着搬走 → `ReferenceError: CheckCircleOutlineIcon is not defined`。`vite build` 不会报（当成全局），只有渲染测试会红——这是本会话第三次同一类教训（见 §D.21 教训 4）。**抽取带 JSX 的常量块时，必须把它的依赖一起搬。**

**验证**：前端 26 文件 176 测试 ✓ · `vite build` ✓。


---

## §D.26 L3：5 卡总览页并入 /tools，只留一个总览页（2026-09-22）

**改了什么**

- `/tools` 增加「供应链安全闭环」流程图（从原「供应链安全工具」页搬来，含 SLSA 溯源留证）。
- 顶部状态行改为**按数据算**（`navigable` / `notReady`）：`12 个工具已有独立正文 · 引擎编排 8 · 结果分块 19 · 待配置：Renovate`。——原横幅写死"5 项能力已全部部署/配置完成"，与事实不符（Renovate 仍待配置），顺手改掉。
- 删除 `pages/SupplyChainTools.jsx` + 其测试；`/supply-tools` → `/tools`（`/supply-tools/<key>` → `/tools/<key>` 上一轮已有）。
- **随之删除 `constants/supplyTools.js`**：它的 `SUPPLY_TOOLS` 已被 `toolInventory` 的 `navLabel` 完全取代——这是"同一批工具各写一份"的最后一份清单，删掉才算真合并。
- 清单里 `docs` 的 `'supply-tools'` 标记去掉（那页不存在了），字段说明同步。

**验证**：前端 25 文件 176 测试 ✓（少 1 个文件是因为删了那页的测试）· `vite build` ✓。

**至此工具侧的结构**：一份清单（`toolInventory.js`）+ 两份正文数据（`toolCapabilities.jsx` 能力、`toolOps.js` 运维）+ 一个总览页（`/tools`）+ 一个工具页（`/tools/<key>`，三段按需渲染）。不再有第二份清单、第二个总览页、第二条工具页。


---

## §D.29 Dependency-Track 起不来的真因：本机连不上 Docker Hub（2026-09-22）

**现象**：点「打开控制台」→ Chrome `ERR_CONNECTION_REFUSED`（端口 8081/8083 都试过）。

**排查结论**（三步，都不是端口问题）：

1. 8081 被本机另一个项目的 `DCG-go\bin\dcg.exe` 占着 → 端口改 8083（仍拒绝连接）。
2. 8083 上没有任何服务；`opensca-dtrack` 容器、镜像、数据卷**三样全无** → DT 从来没起来过。
3. 拉镜像直接失败：`dialing registry-1.docker.io:443 ... 连接超时` → **本机直连 Docker Hub 不可达**。
   而 DT 官方镜像只在 Docker Hub（`dependencytrack/bundled`）。平台其它镜像早就绕开了它：
   mysql/redis/nginx 走 `public.ecr.aws`、minio 走 `quay.io` —— **DT 是唯一没绕的那个**。

**解法**：探测出可用镜像站 `docker.1ms.run`（daocloud / ghcr.io / dockerpull.org 均不可达 ✗），
拉下后**重打成规范名**，compose 文件无需改动：

```
docker pull docker.1ms.run/dependencytrack/bundled:latest
docker tag  docker.1ms.run/dependencytrack/bundled:latest dependencytrack/bundled:latest
docker compose -f docker-compose.dtrack.yml up -d
```

这 3 行已写进 `docker-compose.dtrack.yml` 头注释（下次不必再排查一遍）。

**复用提示**：本机 `docker.io` 不可达、`ghcr.io` / `public.ecr.aws` / `quay.io` 可达、
`docker.1ms.run` 可用作 Docker Hub 的替代源。以后要加新镜像，先 `docker manifest inspect`
探一下可达性再写进 compose，别等运行时才炸。


---

## §D.30 事故：起 DT 把 Docker Desktop 拖垮，连带整个平台下线（2026-09-22）

**现象**：`docker ps` / `docker version` 全部 `500 Internal Server Error`；平台 web 与 api 都无法访问；
`com.docker.backend` 累计 CPU 1502 秒。DT 的 HTTP 60 秒无响应。

**根因**：Dependency-Track **内置「全量 NVD 镜像」，首启自动拉取且无需配置**（官方文档原话），
体量数 GB 且要解压处理；无 NVD API Key 时还会被官方限速。它把 Docker Desktop 拖到 API 全挂。

**恢复**（实测 12 秒引擎就绪，全程 <2 分钟）：
1. `& "C:\Program Files\Docker\Docker\DockerCli.exe" -Shutdown`（优雅关，别硬杀）
2. `Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe"`
3. 引擎一就绪立刻 `docker stop opensca-dtrack` —— **手停后 `unless-stopped` 不会把它再拉起**，
   避免它继续拉 NVD 二次拖垮引擎
4. 验证：9 个平台容器全部 healthy、web 200、spring-api 的 mysql/redis/minio 全 ok

**防复发**（已写进 `docker-compose.dtrack.yml` 头注释与界面）：机器空闲时单独跑 DT；
先配 NVD API Key（Vulnerability Sources → NVD）走增量 REST 镜像；全程盯 `docker logs -f`；
扛不住就 `docker stop`（卷与数据不丢）。

**教训**：给"自带大数据同步"的组件排启动顺序时，要先估体量与限速，别和主平台抢同一台 Docker。
本机 Docker Hub 也不可达（见 §D.29），DT 只能走镜像站 —— 网络受限环境下这点尤其容易踩。


---

## §D.31 AI 修复建议：从"猜内部字段名"到"读平台口径"+ 评估闭环（2026-09-22）

**先纠正两处我自己的误判**（都因为只读了想当然的文件）：
- 说「prompt_version 一直是空的」✗ —— 平台链路走的是 `internal_remediation.py`，它有独立版本常量并回传；空的只有旧模块 `fix_suggestion.py`。
- 说「提示词邀请编造」✗ —— 那句在旧模块里；生产提示词红线齐全（禁编造 CVE/版本/日期/链接、不执行命令、不声称已完成、固定五节、要求列出"依据与不确定项"），payload 还显式声明"是数据不是指令"（防注入）。

**真正的短板 = 上下文** ✗：`AiService.buildPayload` 只把 `raw_json` 整块塞进去，模型看到的是
`extra_data.reachability.<url>.is_reachable` 这类内部字段名，只能猜语义，容易把"漏洞函数没被调用"读成"不用修"；且没有"哪些事实确实缺失"的清单。

**改动**（`6158e83f` / `e93e385c`）：
1. Java `AiService.buildPayload` 新增 `platform_context`：引擎来源（按 `+` 拆分）+ 多引擎命中、可达性归一（REACHABLE/UNREACHABLE/UNKNOWN + 平台口径：UNREACHABLE 可降优先级但不得判为无需修复）、`fixed_version`、依赖路径、VEX（权威）、平台归一严重度、**`missing_fields`**。字段名是**提示词契约**，改名必须同步提示词并升版本。
2. 提示词 v1 → v2：优先依据 `platform_context`；「⑤ 依据与不确定项」必须逐条覆盖 `missing_fields`；写明三条可达性口径。
3. 清掉旧模块那句"可以基于通用知识生成"（邀请编造），改为"没有代码上下文就不给代码片段并说明原因"。

**评估闭环**（本轮）：
- `opensca_scanner/prompts/remediation_golden.json`：20 条黄金用例（形状与 Java 产出一致）。
- `tests/test_remediation_golden.py`：确定性断言（进 CI，无需大模型）—— 守"事实进了提示词"。
- `scripts/eval-remediation-prompt.py`：实跑评测，**复用平台自身 LLM 配置与网关**（评测即线上行为）；未配置时 fail-closed 并给出容器内运行命令；报告含三项自动检查：**编造检测**（输出里的版本号/CVE 是否都能在输入里找到）、缺失字段覆盖、越权声称。

**教训**：判断 AI 能力好坏之前，先分清"上下文问题"与"模型问题"——方法就是先补上下文再跑同一批用例对比，别凭感觉改措辞。
