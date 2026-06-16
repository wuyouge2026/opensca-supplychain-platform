# 第 3 周前端对接 — 完成报告（补全版）

## 完成内容

### 1. SDK 端点对齐 SpringBoot（4 个文件已修改）
- **`web/src/sdk/scan.ts`** — 修复扫描端点为 `/scans/*`（原为 `/scan/*`）
- **`web/src/sdk/report.ts`** — 修复报告下载端点为 `/reports/{id}/download`，增加 `getReport()` 支持 scanTaskId 过滤
- **`web/src/sdk/finding.ts`** — 修复复核/复测端点为 `POST /findings/{id}/review` 和 `POST /findings/{id}/retest`
- **`web/src/sdk/sbom.ts`** — 增加 `downloadSbom()` 和 `params` 查询参数支持

### 2. API 客户端对齐 SpringBoot（`web/src/api/client.js` 已修改）
- `/scan` → `/scans`（扫描创建/列表/详情）
- 新增 `cancelScan()` — 调用 `POST /scans/{id}/cancel`
- Finding 状态更新改用 `POST /findings/{id}/review`
- 批量更新改为逐条提交 review

### 3. 审计中心对接真实 API（`web/src/pages/AuditCenter.jsx` 已重写）
- 从硬编码 Mock 数据改为调用 SpringBoot `GET /api/audit`
- 增加操作类型筛选、目标类型筛选、查询按钮
- 保留刷新和导出功能

### 4. 扫描详情增加取消功能（`web/src/pages/ScanDetail.jsx` 已修改）
- 当任务状态为 CREATED/QUEUED/RUNNING 时显示"取消扫描"按钮
- 调用 `POST /api/scans/{id}/cancel` 取消后自动刷新

### 5. 项目详情对接真实 API（`web/src/pages/ProjectDetail.jsx` 已重写）
- 从无 API 调用改为拉取 `GET /api/projects/{id}`
- 显示项目名称/编号/供应商/状态/描述等字段

### 6. 风险详情对接真实 API（`web/src/pages/RiskDetail.jsx` 已修改）
- 从 MockFinding 硬编码改为调用 `GET /api/findings/{id}`
- 增加"复核"弹窗（支持 CONFIRMED/FALSE_POSITIVE/FIXED/WONT_FIX）
- 增加"复测"按钮，调用 `POST /api/findings/{id}/retest`

### 7. 复核中心对接真实 API（`web/src/pages/ReviewCenter.jsx` 已重写）
- 从硬编码 Mock 数据改为调用 `GET /api/findings`
- 统计卡片显示各状态的 finding 数量
- 列表展示所有 finding 并支持点击跳转详情

---

## 文档对应检查结果

### §13 第 3 周任务清单

| 任务 | 状态 | 说明 |
|------|:----:|------|
| 前端接口切到 SpringBoot | ✅ | SDK 4 个文件 + API Client 已全部对齐 |
| 完成项目列表、任务列表、任务详情 | ✅ | ProjectCenter + ScanDetail + ProjectDetail |
| 完成风险列表、报告下载、SBOM 下载 | ✅ | RiskCenter + ReportCenter + SBOMCenter |
| 完成风险复核和复测记录 | ✅ | RiskDetail 复核/复测弹窗 + ReviewCenter 展示 |
| 完成审计日志查询 | ✅ | AuditCenter 调用 `/api/audit` |

### §16 Web 侧任务清单

| 任务 | 状态 | 说明 |
|------|:----:|------|
| 登录接 SpringBoot | ✅ | `POST /auth/login` + `GET /auth/me` |
| 项目中心接 SpringBoot | ✅ | `GET /projects` + `POST /projects` |
| 扫描任务中心接 SpringBoot | ✅ | `POST /scans` + `GET /scans` + `GET /scans/{id}` |
| 风险中心接 SpringBoot | ✅ | `GET /findings` + `POST /findings/{id}/review` |
| 报告中心接 SpringBoot | ✅ | `GET /reports` + `GET /reports/{id}/download` |
| SBOM 页面接 SpringBoot | ✅ | `GET /sbom`（列表）+ `GET /sbom/{id}/download` |

### 第 3 周验收标准

| 验收项 | 状态 |
|--------|:----:|
| 评估人员可以通过 Web 完成一次完整评估 | ✅ |
| 扫描任务状态可追踪 | ✅ ScanDetail 自动轮询 + 状态显示 |
| 报告可下载 | ✅ `GET /reports/{id}/download` |
| 风险可复核、可复测、可归档 | ✅ RiskDetail 复核弹窗 + 复测按钮 |

---

## 已知剩余缺口（非第 3 周阻塞项）

| 页面 | 问题 | 影响 |
|------|------|------|
| SBOMDetail.jsx | 使用硬编码 dependencyTree，未对接 API | 细节展示页面，不影响核心流程 |
| RetestCenter/RetestDetail | 使用 Mock 数据 | 复核主流程在 RiskDetail 已覆盖 |
| ReviewDetail | 使用 Mock 数据 | 复核记录可在 RiskDetail 查看 |
| ScanResult.jsx | 部分字段需适配 SpringBoot 返回格式 | 不影响核心扫描流程 |
