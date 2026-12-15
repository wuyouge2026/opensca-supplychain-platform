# 前端全流程可达性审计（2026-12-15）

**范围**：`web/`（React 18 + MUI v5 + Vite，vitest），API 基址 `/api`（`web/src/api/client.js:3`），后端 `spring-api/`。
**性质**：只读审计。未修改任何源码、未执行 `npm run build` / 安装依赖 / 重启容器。

**结论（一句话）**：客户 → 项目 → 扫描 → 风险处置 → 报告 这条主干在 UI 里能走通；但**资产建档**、**检查表作业绑定扫描（进而管理评估出报告）**、**仓库地址扫描**、**批量扫描**这四处断链或造假，其中「管理评估出报告」和「资产手工建档」是硬阻断。

---

## 1. 导航地图与路由表

### 1.1 导航（`web/src/components/navGroups.jsx`）

| 分区 | 导航项 | 路径 | 源码行 |
|---|---|---|---|
| 工作台 | 仪表板 / AI 助手 | `/`、`/copilot` | navGroups.jsx:44,48 |
| 安全作业·客户与项目 | 客户中心 / 项目中心 / 供应商中心 | `/customers`、`/projects`、`/suppliers` | 60-64 |
| 安全作业·资产梳理 | 资产中心 / SBOM 中心 / 二进制制品 / 供应链拓扑 | `/assets`、`/sbom`、`/binary`、`/topology` | 72-76 |
| 安全作业·技术评估 | 扫描中心 / 工具与引擎 / 许可证策略 | `/scans`、`/tools`、`/license-policy` | 85-90 |
| 安全作业·管理评估 | 检查表评估 / 评估作业 / 合规中心 | `/checklist`、`/checklist/assessments`、`/compliance` | 100-102 |
| 安全作业·整改与防护 | 风险中心 / 复核与复测 / 复测中心 / 修复建议 | `/risks`、`/reviews`、`/retests`、`/remediation-drafts` | 110-113 |
| 安全作业·报告交付 | 报告中心 / 证据中心 | `/reports`、`/evidence` | 121-122 |
| 能力中心 | 能力总览（+ 智能体/知识资产/技能） | `/capabilities`、`/capabilities/{agent,knowledge,skills}` | 132-137 |
| 平台管理（adminOnly） | AI 大模型配置 / 审计中心 / 系统设置 / 角色权限 | `/ai-config`、`/audit`、`/settings`、`/system/permissions` | 145-148 |

### 1.2 路由（`web/src/routes/registry.jsx`，由 `App.jsx:304-305` 生成）

- 正式页面 51 条：`PAGE_ROUTES`（registry.jsx:89-142）。
- 旧链接别名 3 条：`/history/:scanId`、`/findings/:cveId`、`/supply-tools/:toolKey`（registry.jsx:145-150）。
- 纯跳转 10 条：`/enterprise`→`/`、`/scan`→`/scans`、`/scan/batch`→`/scans/batch`、`/history`→`/scans/history`、`/findings`→`/risks`、`/policy`→`/compliance`、`/rules`→`/settings`、`/engines`→`/tools`、`/ai-detection`→`/ai-config`、`/supply-tools`→`/tools`（registry.jsx:153-164）。
- 详情页（不在导航、由列表页进入，正常）：`/customers/:customerId`、`/projects/:projectId`、`/checklist/assessments/:assessmentId`、`/scans/:scanId`、`/scans/:scanId/result`、`/assets/:assetId`、`/suppliers/:supplierId`、`/sbom/:projectName`、`/risks/:riskId`、`/reviews/:reviewId`、`/retests/:retestId`、`/reports/:reportId/preview`、`/compliance/:controlId`、`/tools/:toolKey`。
- `nav:false` 但仍可达：`/scans/batch`、`/scans/history`（ScanCenter 的三个 Tab，`pages/ScanCenter.jsx:21-25`）、`/select-customer`（CustomerGate 重定向）、`/portal`（门户独立壳）。
- 导航→路由一致性由 `test/routes.registry.test.jsx:81-84` 强制（导航项必有路由）。

---

## 2. 逐步可达性

| 步骤 | 页面/路由 | 能否在 UI 完成 | 缺口（evidence） |
|---|---|---|---|
| 客户建档 | `/customers` 客户中心 | ✅ 新建（含单位信息 10 字段）/ 列表 / 进入 / 删除（ADMIN） | 不能编辑：`updateCustomer`（client.js:1464）与 `PATCH /customers/{id}`（CustomerController.java:66）均存在，UI 零调用；CustomerDetail.jsx:208 却写「可在后续编辑中补录」 |
| 项目建档 + 绑客户 | `/projects` 项目中心 | ✅ 新建，含「所属客户」必选下拉，随 `customerId` 提交 | 不可编辑/改绑（后端无 PUT/DELETE `/projects/{id}`：ProjectController.java 仅 24/29/34）；`deleteProject`（client.js:334）指向不存在的端点 |
| 资产梳理 | `/assets`、`/assets/:id` | ❌ 只能**看扫描同步进来的组件**（只读表 + CSV 导出 + 许可证统计） | 手工建档/编辑/删除全无：AssetCenter 只 import `fetchAssets`（AssetCenter.jsx:27）；`upsertAsset`/`deleteAsset`（client.js:292,300）无任何页面引用；后端 `POST/PUT/DELETE /api/assets` + `asset:edit` 齐备（AssetController.java:36-52），权限码也已定义（access/permissions.ts:17） |
| 技术评估·发起扫描 | `/scans`（`pages/Scan.jsx`） | ⚠️ 可上传制品（直传 MinIO，带进度）或填服务器本地路径；8 个引擎可勾选；空选前端拦截 | **仓库地址扫描只在 API**：后端有 `POST /api/scans/repo`（ScanController.java:201），前端无封装（client.js 无 repo 关键字）、无输入框；Scan.jsx:344-352 只有「项目路径」（服务器侧路径），浏览器用户实际只能走上传 |
| 技术评估·进度/取消 | `/scans/:scanId`（ScanDetail） | ✅ 5s 轮询、进度条、阶段消息、取消（`scan:cancel`）、关联项目（ADMIN 事后归档） | — |
| 技术评估·结果 | `/scans/:scanId/result`（ScanResult） | ✅ 按引擎分块、按扫描任务取发现、报告列表下载 | — |
| 批量扫描 | `/scans/batch`（BatchScan） | ❌ **假实现**：`setTimeout` + `Math.random()` 造分数/组件数/发现数，无任何 API 调用 | BatchScan.jsx:76-101（`// Simulate batch scan`），却被 ScanCenter.jsx:23 作为第二个 Tab 暴露 |
| 管理评估·建作业 | `/checklist`（模板）→ `/checklist/assessments` | ✅ 模板上传→解析预览→入库→发布；建作业（项目 + 已发布版本 + 被评估方）；客户级管理评估在客户详情发起 | 客户级作业创建时**不自动绑任何扫描**（ChecklistAssessmentService.java:148-172） |
| 管理评估·填写 | `/checklist/assessments/:id`（ChecklistFillTab） | ✅ 逐条人工判定（单条/批量保存）、冲突高亮、按模块分组、自动回填 | 人工事实（manual-facts）无 UI：`fetchChecklistManualFacts`/`putChecklistManualFacts`（client.js:553,558）零调用，后端 `PUT /{id}/manual-facts` 存在（ChecklistAssessmentController.java:125） |
| 管理评估·绑扫描 | 同上 | ❌ **UI 无此功能** | `bindChecklistScan`（client.js:525）从未被 import（全仓 grep 仅 client.js 与测试 mock）；AssessmentDetail.jsx:101-123 只展示已绑扫描 chip，无绑定控件；后端 `POST /{id}/scans` 存在（ChecklistAssessmentController.java:85） |
| 管理评估·生成/下载报告 | ChecklistReportTab | ❌ 按钮被**永久禁用** | `canGenerate={Boolean(assessment?.scans?.length)}`（AssessmentDetail.jsx:173）→ 无扫描则为 false → 「生成报告」disabled（ChecklistReportTab.jsx:233-236）+ 提示「请先在作业详情里绑定扫描任务」（:242-247），而详情页没有该入口。重算合成、材料缺口、章节 JSON、docx 下载本身都实现好了 |
| 合规检查 / 等保基线 | `/compliance`、`/compliance/:controlId` | ✅ 三套基线可切（dbll_v2 / financial_2024 / basic，ComplianceController.java:39 注释；UI 下拉 ComplianceCenter.jsx:154-168），随基线重载控制项并按同一基线判定（:88-111） | 判定扫描固定取「最近一个 COMPLETED 任务」（ComplianceCenter.jsx:38-42,79-85），用户不能指定扫描任务 |
| 整改·复核/复测 | `/risks/:id`（RiskDetail） | ✅ 确认漏洞/标记误报、发起复测、VEX 判定、生成修复建议草稿 | 「复核与复测」列表行与「查看」都跳 `/risks/:id`（ReviewCenter.jsx:96,113），**`/reviews/:reviewId` 无任何入口**（见 §3）；RetestCenter 行可进 `/retests/:id`，但其「查看」按钮跳 `/risks/:id`（RetestCenter.jsx:109） |
| 整改·修复建议箱 | `/remediation-drafts` | ✅ 生成/列表/详情/人工改正文/认可驳回/删除，且明确「审核不回写业务数据」 | 依赖 `remediation:draft` 权限（RemediationDrafts.jsx:89） |
| 报告·标准报告 | `/reports` 生成向导 | ✅ 选项目 → 选 HTML/PDF/JSON → `POST /projects/{id}/reports`，部分格式失败逐条提示 | 向导的项目列表取 `fetchProjects()` **全量**（ReportCenter.jsx:68），不随当前客户视角收窄 |
| 报告·综合报告 | `/reports`「生成综合报告」 | ✅ 选评估作业 → `POST /projects/{id}/reports/composite` | 只列全部作业（ReportCenter.jsx:163），不校验该作业是否已绑扫描 |
| 报告·客户整体报告 | `/customers/:id` | ✅ `POST /customers/{id}/report`，成功后跳报告中心 | — |
| 报告·查看/下载 | `/reports/:id/preview` | ✅ blob 下载（token 走 Authorization 头）、新标签预览 | 报告预览区本身是占位文案「下载报告以查看完整内容」（ReportPreview.jsx:97-98），不看原件就没有版面预览 |
| 系统设置·用户↔客户 | `/settings`（ADMIN） | ✅ 新建用户时选客户、列表内改绑（只传 customerId）、解绑（只传 clearCustomer），自解绑禁点 | — |
| 修改密码 | `/change-password` | ❌ 页面存在但**无入口** | registry.jsx:96 `nav:false`；Layout 用户菜单只有主题/语言/退出（Layout.jsx:315-336）；全仓无任何 `change-password` 跳转 |

---

## 3. 路由/页面死链（存在但用户到不了，或入口指向别处）

| 类型 | 对象 | 证据 |
|---|---|---|
| 路由无任何入口 | `/reviews/:reviewId`（ReviewDetail，唯一带「发起复测」按钮的复核页） | 该路由 registry.jsx:119；全仓只有它自身 `navigate('/reviews')`（ReviewDetail.jsx:86），ReviewCenter 两处入口都指向 `/risks/:id`（ReviewCenter.jsx:96,113） |
| 路由无任何入口 | `/sbom/compare/:a/:b`（SBOMCompare） | registry.jsx:112；无页面 `navigate` 到它（grep `/sbom/compare` 仅 registry 与 api/sdk） |
| 路由无任何入口 | `/change-password` | 见上表；而 routes.registry.test.jsx:88 的注释声称「走顶栏用户菜单」，与 Layout.jsx:315-336 的实际实现不符——该测试只校验**静态路径**是否在导航里（:86-94 排除动态段），因此死页不会红灯 |
| 孤儿页面文件 | `pages/FindingDetail.jsx`（7 行，跳 `/risks/:cveId`）、`pages/CustomRuleEditor.jsx` | 未被 registry 或任何文件 import（`/findings/:cveId` 已直接由 RiskDetail 承接） |
| 孤儿模块 | `src/mock/*.ts`（dashboard/finding/project/scan） | 无任何页面 import；client.js 的 `MOCK_DATA` 仅在 `DEV && VITE_ENABLE_MOCK_DATA==='true'` 时兜底（client.js:102-104） |

---

## 4. 前端调用 vs 后端端点交叉核对

逐条 grep `spring-api/src/main/java` 的 `@RequestMapping/@*Mapping`，主干端点全部存在：`/customers`(+`/{id}`,`/{id}/report`,`/{id}/softwares`)、`/projects`(+`/{id}`,`/{id}/reports`,`/composite`,`/supply-chain-graph`)、`/assets`、`/scans`(+`/{id}`,`/cancel`,`/attach-project`,`/upload-url`,`/repo`)、`/findings`(+`/search`,`/summary`,`/{id}/review`,`/{id}/retest`,`/{id}/vex`,`/vex/*`)、`/checklist/templates*`、`/checklist/assessments*`（含 `/{id}/scans`、`/{id}/manual-facts`、`/{id}/summary:recompute`、`/{id}/report`、`/{id}/report/download`）、`/compliance/{baselines,controls,check/{scanTaskId}}`、`/reports`、`/evidence`、`/system/{settings,users,permissions,ai-config,rulehub,intel,libpack}`、`/ai/**`。

不一致（前端有函数、后端无端点 / 或语义漂移）：

| 前端 | 后端实际 | 影响 |
|---|---|---|
| `deleteProject`（client.js:334）→ `DELETE /projects/{id}` | ProjectController 无 DELETE | 死调用；一旦有人用就 405 |
| `fetchFindings` 传 `project`、`component`、`search`、`excludeInfo`（client.js:606-611） | `GET /findings` 只接受 `projectId/severity/status/scanTaskId/customerId/assetId`（FindingController.java:39-45） | 这些过滤参数被静默丢弃（现有调用方只用到 assetId/scanTaskId，未暴露） |
| `fetchFindingsPage`（client.js:644，带 page/size/vexStatus/source 打 `/findings`） | 分页与 vexStatus/source 只在 `/findings/search` | 死函数，无调用方 |
| `upsertAsset`/`deleteAsset`/`bindChecklistScan`/`updateCustomer`/manual-facts 系列 | 端点齐备 | **后端已实现，前端未接**（本文核心结论） |
| `POST /projects/{id}/reports` 的 PDF | 缺 Playwright 时后端返回 failures | 前端已正确展示（ReportCenter.jsx:126-133），非缺陷 |

---

## 5. 测试真实度

- 测试文件 **64 个**：`src/test/` 55 个 + 与源文件同目录 9 个（`components/*.test.jsx` 3、`hooks/useActiveCustomer.test.jsx` 1、`pages/ChecklistPages.test.jsx` 1、`pages/ReportCenter.*.test.jsx` 3、`pages/SelectCustomer.test.jsx` 1）。
- `src/test/` 内 `it()` **456** 个；`toMatchSnapshot`/`toMatchInlineSnapshot` **0** 个；`toHaveBeenCalled*` **194** 个。
- 风格是**行为断言**，不是快照/形状断言：页面测试 mock `../api/client` 后断言行内调用与参数，例如 `CustomerPages.test.jsx:114-115`（`linkSoftwareToCustomer` 第二个参数 = 77）、`ReportCenter.generate.test.jsx:67`（`generateProjectReport(projectId,{formats:[...]})`）、`ChecklistPages.test.jsx:159-164`（未绑扫描时「生成报告」禁用）。`findingSearch.api.test.js` 直接断言 query 白名单。
- 覆盖盲区正好落在断链处：**16 个页面无任何测试引用**——`AuditCenter、BatchScan、BinaryCenter、ChangePassword、CustomRuleEditor、FindingDetail、ReportPreview、RetestCenter、RetestDetail、ReviewCenter、ReviewDetail、SBOMCompare、SBOMDetail、ScanDetail、ScanResult、SupplierDetail`。其中 BatchScan（假实现）无测试，Review*/Retest*（复核复测）无测试，ScanDetail/ScanResult（扫描进度与结果）无测试。
- `ChecklistPages.test.jsx:159` 把「未绑扫描 → 禁用生成报告」写成了**期望行为**，等于把断链固化成契约。

---

## 6. 结论与最小修复清单（按性价比排序）

1. **P0**：在 AssessmentDetail 增加「绑定扫描任务」控件（直接接已有的 `bindChecklistScan`，后端 `POST /{id}/scans` 已就绪），否则管理评估永远出不了报告。
2. **P0**：资产中心加「新建/编辑/删除资产」对话框（接 `upsertAsset`/`deleteAsset` + `asset:edit`），或明确把资产定性为「仅扫描产出」并在文案上取消「资产梳理」的建档语义。
3. **P1**：给 `/reviews/:reviewId` 补入口（ReviewCenter 行/查看改指它），或删除该页并统一到 RiskDetail。
4. **P1**：BatchScan 接 `POST /scans`（批量）或从 ScanCenter 摘掉该 Tab——当前的随机数是**会误导用户以为已扫描**的假数据。
5. **P2**：`POST /scans/repo` 前端化（仓库地址输入）；客户资料编辑（PATCH 已就绪）、项目删除/改绑；`/sbom/compare`、`/change-password` 补入口或下线；`routes.registry.test.jsx` 增加「动态路径必须被某页面链接」的校核。

> 审计方式：只读。所有路径均以 `web/src/**` 与 `spring-api/src/main/java/**` 行号为据。
