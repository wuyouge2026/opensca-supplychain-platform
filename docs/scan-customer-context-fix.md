# 扫描创建与客户上下文脱节——修复建议（红框复查延伸）

## 问题

顶栏客户切换器（CustomerSwitcher）是"数据随客户走"的入口：切到"国家能源局"后，
仪表板/风险中心/资产中心/SBOM/供应商/项目中心共 8 个页面的数据都会按
`customerId` 过滤重拉（`useActiveCustomer()` → `fetchXxx({ customerId })` →
后端 `@RequestParam customerId` 过滤，链路已逐页核实）。

但**扫描创建页（/scans）完全没有接入客户上下文**：

- 页面无 `useActiveCustomer()`、无任何客户/项目归属提示；
- 提交体 `createObjectScan({ projectName, ... })` **不带 projectId**；
- 后端 `CreateObjectScanRequest` 虽有 `projectId` 字段，但前端永远不传；
- 结果：`scan_task.project_id = NULL`，扫描任务不挂在任何客户名下。

## 影响链

1. **报告归因断裂**：技术扫描报告的归属链是
   `scan_task_id → scan_task → project.customer_id`（ReportService 注释原文）。
   `project_id = NULL` → 报告无客户归属 → 客户整体报告聚合不到这些扫描；
2. **与业务流矛盾**：刚确认的面板逻辑是"以客户为中心开展检测"，但检测环节
   产出的任务不属于任何客户——"选了国家能源局，扫描却建在虚空"；
3. **资产自动同步失效**：`assetService.syncComponentsFromScan(projectId, ...)`
   对 `projectId == null` 直接返回 0——扫描出的组件**不会**回填资产清单，
   "资产梳理 → 技术检测 → 资产回填"的闭环在这一步断掉；
4. **体验裂缝**：ADMIN 切了客户视角，扫描页却无任何上下文反馈，容易把
   供应商 A 的包扫进客户 B 的评估。

## 修复建议（按优先级）

### R1（核心）：扫描表单接入客户上下文——项目下拉预填

- `Scan.jsx` 引入 `useActiveCustomer()`，把"项目名称"手填输入改为
  **项目下拉选择**（`fetchProjects({ customerId })` 取当前客户下项目）；
- 选中项目后提交体带 `projectId`；未选项目时允许"临时扫描"（保持现行为，
  project_id = NULL），但需在提交按钮旁明示"未关联项目，报告不归入客户"；
- 后端补一道归属校验：`createAndDispatch` 中若 `projectId != null`，
  校验 `project.customer_id` 与当前租户/会话客户一致（防止把扫描挂到
  别家客户的项目下——A-08 修复过三个创建入口，JSON 直传入口仍缺这层）。

### R2（配套）：校验失败的前端提示

项目归属校验失败（404/403）时，前端展示可读错误（沿用
`dispatchFailureMessage` 脱敏），提示"请先在项目中心创建该项目，或切换到
正确的客户视角"。

### R3（体验）：扫描中心页头显示当前客户视角

`Scan.jsx` 页头加一行"当前客户视角：{客户名}"（复用 `useActiveCustomer`
+ 客户名解析），与顶栏切换器状态呼应，消除"选了客户但页面没反馈"的割裂感。

### R4（可选，收益大但改动多）：临时扫描的事后归档

允许先扫、后归档：扫描详情页提供"关联到项目"操作，把 `project_id = NULL`
的任务补挂到某项目（触发资产同步补跑）。这能把"快速验证一次"与"正式
评估流程"两种用法都保留，但需要额外接口与权限设计，建议单独排期。

## 不建议的方案

- **强制扫描必须选项目**：会破坏"快速上传一个包看看"的临时用法（任务 90/101/102/103
  都是这种），且后端已对无项目任务做了租户隔离（tenant_id 直挂，审计 F-3），
  砍掉灵活性收益低；
- **隐式注入**（前端在 client.js 统一给所有请求塞 customerId）：违反既有设计
  注释"由页面显式传入 customerId，不在此层隐式注入"，会把无 customerId 的
  接口也卷进过滤语义。

## 工作量预估

| 项 | 内容 | 量 |
|---|---|---|
| R1 | Scan.jsx 项目下拉 + 提交带 projectId + 后端归属校验 + 测试 | 1 天 |
| R2 | 校验失败提示 | 随 R1 |
| R3 | 页头客户视角提示 | 0.5 天 |
| R4 | 事后归档接口 + 详情页操作 + 资产补跑 | 1-2 天（建议单独排期） |
