# P0-2 前端流程断点修复报告（2026-12-15）

范围：只改 `web/`，未触碰 `spring-api/` 与 `opensca_scanner/`；未重启容器、未重建镜像。
`web/dist` 由 `npm run build` 重新产出（nginx 直接服务该目录）。

---

## 断点 1：检查表作业无法绑定扫描 →「生成报告」永久禁用

### 修复前证据

- `web/src/api/client.js` 有 `bindChecklistScan(id, scanTaskId, isPrimary = true)`
  （`POST /checklist/assessments/{id}/scans`），但全仓 **0 个调用点**（只有定义）。
- `web/src/pages/AssessmentDetail.jsx` 只展示已绑定的扫描（`assessment.scans`），没有任何绑定入口；
  `canGenerate={Boolean(assessment?.scans?.length)}` 对新建作业恒为 `false`。
- `ChecklistReportTab.jsx` 的「生成报告」按钮 `disabled={... || !canGenerate}`，
  页面没有让用户自己把 `canGenerate` 变成 true 的手段——按钮永远是死的。
- 后端 `ChecklistAssessmentController#bindScan`（`POST /{id}/scans`）与
  `ChecklistAssessmentService#bindScan` 均可用；作业详情返回 `scans[]`
  （每项 `{scanTaskId, isPrimary, status}`）。

### 改动

`web/src/pages/AssessmentDetail.jsx`

- 新增「关联扫描任务」区（在「绑定的扫描任务」卡片内）：
  - 已绑定扫描继续用 Chip 展示：`#id · STATUS · 主扫描`；
  - 项目级作业：`选择本项目已完成扫描` 下拉 + `设为主扫描` 勾选 + `绑定` 按钮；
    绑定调用 `bindChecklistScan(assessmentId, scanTaskId, isPrimary)`，成功后重新拉作业详情。
  - 候选来源：`fetchScanTasks()`（`GET /scans`）。**该接口只支持 limit/offset，没有 projectId 参数**
    （`ScanController#list` 仅接收 limit/offset），因此由导出的纯函数
    `completedProjectScans(tasks, projectId)` 在前端过滤「同项目 + `COMPLETED`」。
    服务端 `bindScan` 仍会校验扫描任务属于该作业的项目，前端过滤只是少给错误候选。
  - `isPrimary` 默认 `true`；取消勾选后按 `isPrimary=false` 绑定。
- 客户级作业（`project_id IS NULL`）：不请求 `/scans`，显示
  「客户级作业暂无关联项目扫描；请改用项目级作业，或先绑定客户下的项目。」
  **说明**：作业详情接口（`ChecklistAssessmentService#get`）并不返回 `scope`，
  页面上可靠的判据只有 `assessment.projectId` 为空；客户级作业没有项目，也就没有项目扫描可绑。
- 顶部 `项目 #undefined` 之类占位改为：有项目显示 `项目 #N`，无项目显示 `客户级作业`。

`web/src/pages/ChecklistReportTab.jsx`

- `canGenerate=false` 时在「生成报告」按钮旁直接写明
  「需先绑定扫描任务并重算快照」，不再只有一个沉默的禁用按钮（原有 warning Alert 保留）。

### 解绑接口结论（重要）

后端**没有** `DELETE /checklist/assessments/{id}/scans/{scanTaskId}`，也没有任何
`DELETE FROM checklist_assessment_scan` 的实现：`ChecklistAssessmentController` 无 `@DeleteMapping`，
`ChecklistAssessmentService` 只有 `INSERT ... ON DUPLICATE KEY UPDATE is_primary`。
因此按任务要求**没有发明解绑按钮**；需要解绑时得先补后端接口。

### 测试

`web/src/pages/ChecklistPages.test.jsx` 新增/加强 4 条：

- `completedProjectScans` 只保留同项目 + `COMPLETED`（含 null/undefined 边界）；
- 选择器只提供本项目已完成扫描（RUNNING、他人项目不出现），点击绑定断言
  `bindChecklistScan('7', 38, true)`，且绑定后重新拉作业详情；
- 取消「设为主扫描」后按 `isPrimary=false` 绑定；
- 客户级作业（`projectId=null`）显示提示、不渲染绑定按钮、不请求 `/scans`；
- 既有「未绑定扫描禁用生成报告」用例追加断言提示文案「需先绑定扫描任务并重算快照」。

---

## 断点 2：资产中心只读，无法建档

### 修复前证据

- `web/src/pages/AssetCenter.jsx` 只调用 `fetchAssets`，表格只有「详情」与两个只读分析按钮。
- `api/client.js` 的 `upsertAsset`（`POST /assets`）与 `deleteAsset`（`DELETE /assets/:id`）
  全仓 **0 个引用**（只有定义）。
- 后端 `AssetController` 有完整 CRUD，写操作统一 `@RequirePermission("asset:edit")`；
  DTO `UpsertAssetRequest{projectId, name, version, ecosystem, purl, license}`，`name` 为 `@NotBlank`。

### 改动

`web/src/api/client.js`

- 新增 `updateAsset(id, asset)` → `PUT /assets/:id`。
  不能复用 `POST /assets` 做编辑：后端 `createAsset` 是纯 INSERT（忽略 id），
  对已有资产提交会多出一条重复记录。顺手纠正 `upsertAsset` 的注释（它是创建，不是 upsert）。

`web/src/pages/AssetCenter.jsx`

- 新增「新建资产」按钮与新建/编辑共用的 MUI 对话框：
  所属项目（下拉）、资产名称（必填）、版本、生态、PURL、许可证。
  提交载荷与 `UpsertAssetRequest` 逐字段一致：`{projectId, name, version, ecosystem, purl, license}`。
- 新增行内「编辑」「删除」：
  - 编辑：预填当前值，调用 `updateAsset(id, payload)`；
  - 删除：`window.confirm` 二次确认后调用 `deleteAsset(id)`；
  - 两者都 `stopPropagation`，不会误触发行点击跳详情。
  - 保存/删除成功后重新 `fetchAssets`，不靠内存假状态。
- 权限门：复用既有 `usePermissions()`，`asset:edit` 为 true 才渲染三个入口
  （`fail-closed`：权限未加载/`/me` 失败时不显示）。403 仍会以错误条形式展示。
- 资产必须选项目：后端隔离与列表可见性都挂在 `project_id` 上
  （`listAssets` 按 `a.project_id` 过滤，`getAsset` 要求项目属于本租户）；
  不选项目建出的行任何列表都看不到，因此前端先拦一次并提示。
- `normalizeAsset` 补 `projectId` / `purl`，供编辑预填。

### 测试

`web/src/test/AssetCenter.test.jsx`：原 5 条保留，新增 5 条：

- 新建：选择项目并填全字段后，`upsertAsset` 收到与后端 DTO 完全一致的 payload，且刷新列表；
- 编辑：预填当前值，`updateAsset(1, payload)` 带正确的 id 与字段；
- 删除：确认后 `deleteAsset(1)` 并刷新；
- 取消确认时不发请求；
- 无 `asset:edit` 权限时三个入口都不渲染。

---

## 断点 3：`BatchScan` 是假页面（已整体删除）

### 修复前证据

- `web/src/pages/BatchScan.jsx` `handleStartBatch` 用 `setTimeout` +
  `Math.round(50 + Math.random() * 50)` / `Math.round(20 + Math.random() * 200)` /
  `Math.round(Math.random() * 30)` 伪造 score / components / findings，
  **零 API 调用**，却作为结果展示给用户。
- `ScanCenter.jsx` 把它挂成第二个 Tab；`routes/registry.jsx` 注册了 `/scans/batch`；
  `NavBreadcrumb.jsx` 有对应面包屑；`Scan.jsx` 还有「批量扫描模式」按钮跳 `/scan/batch`。

### 改动

- 删除 `web/src/pages/BatchScan.jsx`。
- `ScanCenter.jsx`：移除 import 与「批量扫描」Tab，只剩「单项目扫描 / 扫描历史」；
  注释写明**为什么删除**（伪造数据、零 API）以及「不要用另一个桩页面补回来」。
- `routes/registry.jsx`：从 `PAGE_ROUTES` 移除 `/scans/batch`，改为
  `REDIRECT_ROUTES: { path: '/scans/batch', to: '/scans' }`；`/scan/batch` 直接指向 `/scans`。
- `NavBreadcrumb.jsx`：删除 `/scans/batch` 面包屑规则（最长前缀注释同步改为 `/scans/history`）。
- `Scan.jsx`：删除「批量扫描模式」按钮——它指向的 `/scan/batch` 现在会跳回本页，
  留着就是一个点回原地的死按钮。
- 相关注释（`navGroups.jsx` / `Layout.jsx` / 注册表头）同步更新为两个 Tab。

### 测试

- `web/src/test/ScanCenter.test.jsx`：删除 `/scans/batch` 深链用例；新增
  「批量扫描已移除：只剩两个 Tab，`批量扫描` 文本不存在」。
- `web/src/test/routes.registry.test.jsx`：断言 `/scans/batch` 不在 `PAGE_ROUTES`、
  仍在 `REDIRECT_ROUTES` 且目标 `/scans`；并用 `MemoryRouter` + `Navigate` 实际渲染，
  断言访问 `/scans/batch` 后 pathname 为 `/scans`。
- 未新增/保留任何批量扫描桩页面。

---

## 断点 4：`/reviews/:reviewId` 死路由

### 修复前证据

- `ReviewDetail.jsx` 是全站唯一带「发起复测」动作的页面（`handleRetest`），
  但 `ReviewCenter.jsx` 的行点击与「查看」按钮都 `navigate('/risks/' + f.id)`，
  没有任何入口链到 `/reviews/:id`。

### 改动

- `web/src/pages/ReviewCenter.jsx`：操作列新增「复核详情」按钮 →
  `/reviews/{reviewId}`（reviewId = finding id，与 `ReviewDetail` 的 `useParams` 一致）；
  原有「查看」→ `/risks/:id` 保留。

### 测试

- 新增 `web/src/test/ReviewCenter.test.jsx`：点击「复核详情」落到 `/reviews/7`；
  点击「查看」仍落到 `/risks/7`。

---

## 门禁结果

```
cd web
npm run typecheck   → 通过（tsc --noEmit，无输出）
npx eslint src      → 0 errors / 9 warnings（均为改动前已有）
npx vitest run      → 65 files / 529 tests / 0 failed
npm run build       → 通过（vite build，dist 已更新）
```

基线 64 files / 516 tests；本次新增 `ReviewCenter.test.jsx`（+1 file）与 13 条用例，
其中 BatchScan 深链用例被删除、替换为重定向用例。

## 已知边界（未在本次改动范围）

- 检查表作业解绑：后端无接口，前端无按钮（见断点 1 结论）。
- `GET /scans` 不支持按项目过滤，项目候选在浏览器侧过滤；扫描任务量大时请求体偏大，
  后续如需优化应在后端加 `projectId/status` 查询参数。
- 客户级作业的列表目前被后端 `JOIN project` 挡住（`scope='CUSTOMER'` 的作业不会出现在作业列表），
  属后端问题；本次只保证详情页不崩并给出可理解提示。
