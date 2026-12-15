# 2.1：把「生成报告」向导变成真的

日期：2026-12-15
来源：`2026-12-15-gap-analysis.md` §2.1

## 问题（实测）

`ReportCenter.jsx` 的「生成报告」向导：

```js
const handleGenerate = () => {
  setReports(prev => [{ name: `${selectedProject} 安全报告`, status: '生成中', ... }, ...prev])
  setDialogOpen(false)
}
```

- 不发任何请求，只往本地 state 塞一条「生成中」假记录（刷新即消失）
- 项目选项是**硬编码的 5 个假项目名**（`spring-boot-app`、`react-frontend`…）
- 第 3 步的 `includeSbom/includeSast/includeAi` 三个选项后端完全不读
- 后端没有「按项目生成标准报告」的接口

## 可用的真实原料（已核实）

- 扫描完成时，scanner 的 `scanner_runtime.py:220-259` 产出并把整份报告写入对象存储：
  - `result.json`：摘要（business_task_id / project_id / overall_score / total_findings …）
  - **`report.json`**：**完整 `Report` 模型**（`JSONRenderer.render_to_dict(report)` 的序列化，含
    `all_findings`、`enhanced_components`、`dimension_scores`、`compliance_results`、
    `compliance_mapping`、`verdict`、`detector_status`、`sbom_entries` 等）
  - 这些对象在 `report` 表里有行（`name='report.json'`，`object_key='results/scan_xxx/report.json'`）
- scanner 侧有渲染器：
  - `core/report/html_renderer.py` → `HTMLRenderer`（`render(report, output_path)`）
  - `core/report/json_renderer.py` → `JSONRenderer`
  - `core/report/pdf_renderer.py` → `PDFRenderer`（**依赖 Playwright**；已在容器实测**未安装**，
    `import playwright` 失败）
- Spring 侧可读 MinIO（`ReportService` 已用 `GetObjectArgs`），可写对象（`ReportCompositeService.putObject`）
- 已有内部渲染端点的模式：`internal_composite.py` / `internal_customer.py`（`POST` 内部路径）
- 已有报告生成接口：`POST /api/projects/{projectId}/reports/composite`（综合报告，docx）、
  `POST /api/checklist/assessments/{id}/report`、`POST /api/customers/{id}/reports`

## 契约

### scanner 新端点

`POST /api/internal/reports/render`（路径前缀以现有 internal 路由的挂载方式为准）

请求：
```json
{ "report": { /* 完整 Report 模型 dict，即 report.json 的内容 */ },
  "formats": ["html", "json"] }
```

响应 200：
```json
{ "files": [
    { "format": "html", "filename": "xxx.html", "contentBase64": "..." },
    { "format": "json", "filename": "xxx.json", "contentBase64": "..." } ],
  "failures": [ { "format": "pdf", "reason": "当前环境未安装 Playwright，无法生成 PDF" } ] }
```

校验：
- `formats` 为空 → 400
- 未知 format → 400 并列出可用格式
- `report` 缺失 → 400
- **PDF**：Playwright 可用就渲染；不可用则放进 `failures` 并给可读原因（不 500、不让整次请求失败）
- 实现方式：`Report(**report_payload)` 还原模型 → 用现有 `HTMLRenderer` / `JSONRenderer` / `PDFRenderer`
  渲染到临时目录读文件字节 → base64 返回（不要新写渲染逻辑）

### Spring 新端点

`POST /api/projects/{projectId}/reports`

请求：
```json
{ "formats": ["html", "json"] }
```

流程：
1. 租户作用域校验项目归属（不属于当前租户 → 404）
2. 找该项目**最近一次已完成扫描**：`scan_task` 中 `project_id=? AND status='COMPLETED' ORDER BY id DESC LIMIT 1`
   （没有 → 400「该项目还没有已完成的扫描，无法生成报告」）
3. 取该扫描的 `report.json` 在 `report` 表里的对象键（`scan_task_id=? AND name='report.json'`），
   从 MinIO 读并解析为 JSON（读不到/解析失败 → 400 可读错误）
4. 调 scanner 新端点渲染（透传 `formats`）
5. 对每个 `files[*]`：base64 解码 → `putObject` 到新对象键（如
   `reports/standard/<tenantId>/<projectId>/<timestamp>.<ext>`）→ `INSERT INTO report`
   （`scan_task_id`、`business_task_id`、`name`、`format`、`object_key`；`assessment_id` 留空）
6. 审计：按现有 `AuditService.record` 惯例记一条（可新增动作常量或复用报告类动作，注释说明）
7. 返回：
```json
{ "projectId": 30, "scanTaskId": 107,
  "reports": [ { "id": 601, "name": "...", "format": "html" } ],
  "failures": [ { "format": "pdf", "reason": "..." } ] }
```
- 若某 format 失败，其余成功的照常登记，失败项放 `failures`（**不要整次回滚**，除非一个成功都没有；
  全失败时返回 400/502 可读错误）

### 前端（ReportCenter）

- 第 0 步项目选项：改用真实项目列表（`fetchProjects()`，已有；不在前端写死名字）
- 第 1 步格式：HTML / JSON 可用；**PDF 保留但若后端返回失败要显示可读原因**（不要假装成功）
- 第 3 步 `includeSbom/includeSast/includeAi` 三个选项**没有后端支持**：删掉该步，向导变成 2 步
  （选择项目 → 选择格式）
- 「生成」调用新接口：loading 禁用按钮；失败显示可读错误；成功后刷新报告列表（用返回的
  `reports` 或重新 `fetchReports`）；有 `failures` 时提示哪些格式没成功及原因
- `client.js` 新增 `generateProjectReport(projectId, payload)` → `POST /projects/{id}/reports`
- 「生成综合报告」按钮与流程保持不动

## 验收

- [ ] 选真实项目 + HTML → 后端真的产出一份报告行，能在列表里看到并下载（下载走既有 `/reports/{id}/download`）
- [ ] 选 JSON → 同样
- [ ] 选 PDF（Playwright 未装）→ 返回可读失败原因，不假装成功、不 500
- [ ] 选没有已完成扫描的项目 → 可读 400
- [ ] 冒名项目（别的租户）→ 404
- [ ] 前端不再有硬编码项目名；假生成逻辑已删除
- [ ] 既有测试全绿（后端 569+ / 前端 465+）
