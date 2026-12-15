# 2.1 前端落地报告：把「生成报告」向导变成真的

日期：2026-12-15
范围：仅前端（`web/`），未改后端/scanner 代码。

## 改了什么

### `web/src/api/client.js`

- 新增 `generateProjectReport(projectId, payload)`，紧跟 `generateCompositeReport`：
  `POST /projects/{encodeURIComponent(projectId)}/reports`，body 透传 `payload`。

### `web/src/pages/ReportCenter.jsx`

- 第 0 步「选择项目」改为复用页面已有的真实项目列表（挂载时 `fetchProjects()` 的
  `projects` state），不再写死 5 个假项目名；无项目时显示「暂无可选项目」。
- 向导从 3 步改为 2 步：`steps = ['选择项目', '选择格式']`；删除第 3 步的
  `includeSbom` / `includeSast` / `includeAi` 三选项及其 state、`Switch` 导入。
- 第 1 步格式仍为 HTML / PDF / JSON 复选框；提交时转成小写数组交给后端，
  PDF 是否可用以后端为准。
- 提交改为 `async handleGenerate`：
  - 生成中 `generating=true`，提交按钮显示 `CircularProgress` 并禁用，取消/上一步/
    关闭对话框/复选框在飞行中一并禁用；成功后重置向导并关闭对话框。
  - 成功（含部分失败）后调用 `reloadReports()` 重新拉取列表。
  - 失败时对话框保持打开，在对话框内用 `Alert severity="error"` 展示 `err.message`
    （后端可读消息），不关闭、不刷新列表、不出现任何成功文案。
- 删除整条假记录插入路径（`setReports(prev => [...])` 已移除）。
- 部分失败：响应 `failures` 非空时，在页面顶部（报告列表上方）显示
  `Alert severity="warning"`，关闭对话框后仍可见，格式化为
  「以下格式未生成：PDF（当前环境未安装 Playwright，无法生成 PDF）、…」。
- 保留「生成综合报告」按钮及 `composite*` 流程不动。

## 实际发出的请求

选择项目 id 为 `30`（单选框值为后端返回项目 `id` 的字符串），勾选 HTML 和 JSON：

```http
POST /api/projects/30/reports
Content-Type: application/json

{ "formats": ["html", "json"] }
```

- 路径由 `encodeURIComponent(projectId)` 编码；格式顺序按页面复选框顺序
  （HTML、PDF、JSON）过滤后小写化。
- 下载仍复用既有 `getReportDownloadUrl(id)`（`/api/reports/{id}/download`）。

## failures 如何呈现

后端 200 但 `failures` 非空时（例：`[{ format: 'pdf', reason: '当前环境未安装 Playwright，无法生成 PDF' }]`）：

1. 不把这次生成当作完全成功静默处理：先记录警告文案
   `以下格式未生成：<FORMAT 大写>（<reason>）`，多项以「、」连接；
2. 关闭向导并刷新报告列表，让已成功格式的行出现在列表里；
3. 页面顶部展示该 `Alert severity="warning"`（可关闭），用户能明确看到哪些格式
   没生成、为什么。

全部失败时后端返回 4xx/5xx，走 `catch` 分支：对话框内 `Alert severity="error"`
展示后端消息，向导不关闭。

## 测试

新增：

- `web/src/test/ReportCenter.generate.test.jsx`（4 个用例）
- `web/src/pages/ReportCenter.generate.test.jsx`（4 个用例，同仓库既有的双目录测试布局）

覆盖：

1. 项目选项来自真实 `/projects` 列表；硬编码 5 个假项目名均不出现；向导无第 3 步
   （无「包含 SBOM / SAST / AI」）；
2. 选择项目与格式提交时调用 `generateProjectReport('31', { formats: ['html', 'json'] })`，
   成功后刷新 `fetchReports` 并关闭对话框；
3. 返回 `failures` 时页面出现「以下格式未生成」并含 `PDF` 与原因文本；
4. 接口报错时展示可读消息，对话框保持打开，`fetchReports` 不再额外调用，
   无成功文案。

同时给既有 `ReportCenter.composite.test.jsx`（`web/src/test/` 与 `web/src/pages/`）
和 `ReportCenter.customer.test.jsx`（`web/src/pages/`）的 `api` mock 补上
`generateProjectReport: vi.fn()`，保持全绿。

### 门禁结果

在 `web/` 下，`$env:TMP` / `$env:TEMP` 指向 `web/.cache/tmp`，依次执行：

```
npm run typecheck && npx eslint src && npx vitest run && npm run build
```

- `tsc --noEmit`：通过（exit 0）
- `eslint src`：0 errors，10 warnings（均为既有 `react-hooks/exhaustive-deps` 警告，
  其中 `ReportCenter.jsx:85` 一条为改动前已存在）
- `vitest run`：**60 个测试文件 / 473 个测试全部通过**（465+ 达标）
- `vite build`：成功（33.49s），产物已更新（含 `dist/assets/ReportCenter-*.js`）

## Concerns

- **前后端联调仅在 mock 层验证**：本次按任务只改前端，未连接真实 `/api/projects/{id}/reports`
  端点做运行时验证；真实响应字段（`reports` / `failures`）由并行后端实现对齐契约。
- **既有 B2 遗留（不在本次范围）**：`client.js` 的 `fetchReports(filters)` 目前只透传
  `scanTaskId`、`customerId`，没有透传页面已传的 `projectId`（`reportFilters()` 里有
  `projectId`）。因此在「项目」筛选激活时，本页 `reloadReports()` 刷新报告列表会丢掉项目
  过滤条件。这是 B2 引入的既有问题，建议后续单独修复 `fetchReports` 增加
  `if (filters.projectId) params.set('projectId', filters.projectId)`。
- `fetchProjects()` 目前不带客户/租户过滤，沿用页面既有筛选逻辑；向导项目列表与顶部
  「项目」下拉同源。
- 若生成成功但随后 `fetchReports` 刷新失败，页面沿用既有 `error` state 的降级展示
  （列表为空行内显示错误），生成本身已成功的状态不会回滚。
