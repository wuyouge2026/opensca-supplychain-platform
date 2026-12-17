# 平台管理 P1 修复实现记录（2026-12-17）

对应审计：`docs/superpowers/specs/2026-12-17-audit-platform-admin.md` §六 P1 第 2–5、7 项
（AI 通道 channelId 属 P0/并行代理范围，本记录不覆盖）。

范围：审计中心（前后端）、系统设置自操作 guard（前端）、角色权限
（后端 3 个注解 + 前端矩阵/前端 gating）。**未触碰** `AiConfigService`（并行代理持有）、
`opensca_scanner/`；未重建 docker、未重启服务、未改库。

基线：后端 1067 run / 0 failures；前端 77 files / 638 tests / 0 failures。

---

## Fix 1 — 审计中心

### 1a. 后端（`spring-api`，audit 包）

审计中心页面此前只调 `GET /api/audit`（`action`/`targetType`/`limit`，无分页、无 detail 过滤、
无动作字典），且页面从不传 limit（后端默认 100）——管理者永远只见最近 100 条，导出也只有前 100。

新增（`AuditController` + `AuditService`，两者都在 `/api/audit` ADMIN 前缀下，且各自保留
`AdminGuard.requireAdmin()` 第二道门）：

| 端点 | 参数 | 说明 |
|---|---|---|
| `GET /api/audit/search` | `action`（精确）、`targetType`（精确）、`q`（detail_json LIKE）、`page`（从 0，负数归 0）、`pageSize`（钳制 [1,500]） | response `{items, total, page, pageSize}`；`items` 元素与旧接口完全一致（含 `detail`），旧消费方按数组消费处已随页面迁移 |
| `GET /api/audit/actions` | 无 | `GROUP BY action` 的真实动作名 + 条数，按条数降序、同数按名排序——下拉错位在结构上不可能重现 |

实现要点：
- `AuditService.searchAudits`：**COUNT 与明细共用同一段 WHERE**（`baseSql` 复用），避免
  「总数与翻页各说各话」；明细 `ORDER BY created_at DESC, id DESC`（同秒写入有稳定序）；
  `LIKE CONCAT('%', ?, '%')` 参数化（无注入面），`q` 先 trim。
- `pageSize` 钳制 `AuditService.MAX_PAGE_SIZE = 500`，与既有 limit 口径一致；`page<0 → 0`。
- 旧 `GET /api/audit` 原样保留（响应形状数组、参数不变），旧脚本/调用方向后兼容。

测试（`AuditSearchTest` 4 例 + `AuditControllerEndpointsGuardTest` 4 例，含既有
`AuditControllerAdminGuardTest` 3 例回归）：
- 三个过滤器同时出现在 COUNT 与明细 SQL（共享 WHERE 锁死）；
- `q` trim、空白过滤不进 WHERE；
- `pageSize=5000 → 500`、`page=-3 → OFFSET 0`；
- `/actions` 返回真实动作名 + 条数；
- 两个新端点非管理员/未登录 → `ForbiddenException` 且**不触达数据层**；管理员放行；
- 旧接口仍可用。

### 1b. 页面重建（`web/src/pages/AuditCenter.jsx`）

- **服务端分页**：`TablePagination`（rowsPerPageOptions 20/50/100/200/500），`page/pageSize`
  每次翻页都发给 `/audit/search`，`total` 来自服务端 COUNT——任意历史行可达。
- **动作字典**：`fetchAuditActions()` 填充下拉（真实动作名 + 条数），字典加载失败退化为
  「全部」单项（不拖垮页面）；写死的 `LOGIN/SCAN/CANCEL_SCAN/REVIEW` 幻觉选项全部删除。
- **detail 查看**：每行「查看」按钮打开详情弹窗，`JSON.stringify(detail, null, 2)` 放进
  `<pre data-testid="audit-detail-json">`；React 文本插值天然转义（测试断言 `<script>`
  只作为文本出现、`pre.querySelector('script') === null`）。detail 为空的行无按钮。
- **导出诚实化**：`handleExport` 按当前过滤器调 `/audit/search`（`pageSize=500` 上限），
  CSV 列加「详情」；命中数 > 500 时显式告警「命中 N 条，导出仅含最新 500 条」（severity=warning），
  不再冒充全量。
- **检索框**：`q` 对 detail_json 的服务端 LIKE（点「查询」提交，不逐键打后端）。
- 顺带修复审计 P2 colSpan=7（表头现 7 列，span 一致）；actionColor 改按动作前缀
  （AUTH_/SCAN_/CHECKLIST_/REPORT_/COPILOT_）映射，删除永远命不中的中文 key。

### 1c. 测试（`web/src/test/AuditCenter.test.jsx`，新增 13 例）

- 服务端参数：初载发 `page/pageSize`；点查询把 action/q 发到服务端并回第一页；
  翻页以新 page 重发。
- 动作字典：选项来自真实动作名（带条数），旧幻觉动作名断言不存在；字典失败不拖垮页面。
- 详情弹窗：pretty-print、HTML 转义、空 detail 无按钮。
- 导出：沿用当前过滤器 + pageSize=500；命中超限告警（含 1757/500 断言）；失败回显。
- 空态/加载失败。

## Fix 2 — 系统设置自操作 guard（`web/src/pages/SystemSetting.jsx`）

后端口径（`UserAdminService.update`）：`self && (role/roles/enabled/customerId/clearCustomer)`
→ 400「不能修改自己的角色、客户绑定或启用状态」。前端补齐（原来只禁了编辑角色与解绑）：

- 自己的行：**停用/启用**按钮 `disabled={isSelf(u)}`，`Tooltip`「不能停用或启用自己的账号，
  请由其他管理员操作」；
- 绑定弹窗对自己的行：**保存绑定** `disabled={... || isSelf(bindingEditUser)}`（与解绑按钮
  同口径）；绑定**入口保留**（可查看自己当前的绑定），弹窗内两个写按钮都禁用；
  说明文案改为「后端会拒绝自改客户绑定（改绑/解绑都不行）」。
- `fetchCurrentUser` 不需要：页面沿用既有 `storedIdentity().username` 判 self
  （与编辑角色按钮同一判定源，`/me` 的 username 与之同源）。

测试（`SystemSetting.test.jsx` 增 2 例 + 1 例文案更新）：
- 自己的行 toggle 禁用 + tooltip 文字可见（MUI portal 渲染断言）；他人行不受影响；
- 自己的行绑定弹窗内「保存绑定」「解绑」都禁用 + 文案更新；
- 非 self 行 toggle/绑定入口不受 guard 误伤。

## Fix 3 — 角色权限

### 3a. 后端注解（`report:export`）

三个报告端点补 `@RequirePermission("report:export")`：

| 端点 | 文件 |
|---|---|
| `GET /api/reports/{id}/download` | `ReportController#download` |
| `POST /api/projects/{projectId}/reports`（标准报告） | `ReportGenerationController#generate` |
| `POST /api/projects/{projectId}/reports/composite` | `ReportCompositeController#generate` |

**门户豁免（决策）**：门户下载是**独立端点** `GET /api/portal/reports/{id}/download`
（`PortalController`，`@RequirePermission("portal:view")`，内部走
`ReportService.openDownloadForCustomer` 做客户归属校验），与人工端点不共享控制器方法——
注解加不到它头上，也无须加：CUSTOMER 角色只有 `portal:view`（V28），给它挂 `report:export`
会把门户下载锁死。`AuthInterceptorPortalTest` 既有断言（`/api/reports` 对门户账号 403）
继续成立：门户账号即使知道人工端点路径也被拦截器硬隔离挡住。
测试 `ReportEndpointPermissionTest#门户下载端点保持portalView豁免` 反向钉住（若有人把
`report:export` 误加到 PortalController 会变红）。

**Copilot 路径（确认不受影响）**：Copilot 的 report.generate/composite 确认执行
（`CopilotActionService.executeReport`）**直调 `ReportGenerationService` /
`ReportCompositeService`**，不经任何控制器——方法级注解对该路径不可见（构造上不可能命中）；
其动作级判权在提案闸门（`CopilotActionRegistry` REPORT_GENERATE 的 `report:export`）完成，
由既有 `CopilotActionService*Test` 锁定。注解只影响人工 HTTP 端点。

### 3b. 前端 gating（`checklist:manage`）

此前前端零 guard：无权限 USER 在评估中心看到全部写按钮，点了 403。按「写端点收口、
读取不动」加 `usePermissions().has('checklist:manage')`：

| 页面 | 收敛的写入口 | 保持可用（读） |
|---|---|---|
| `AssessmentCenter.jsx` | 新建作业（无权限不渲染 + 文字说明） | 作业列表 |
| `AssessmentDetail.jsx` | 绑定扫描（区块隐藏）、执行自动回填（禁用 + 说明） | 作业详情、扫描列表 |
| `ChecklistFillTab.jsx` | 人工判定 Select、批量置（隐藏）、情况说明/应答人（禁用） | 条款列表、判定展示 |
| `ChecklistReportTab.jsx` | 重算合成、生成报告、保存到作业（禁用 + 说明） | 快照/缺口/口径展示、下载报告（GET 无注解） |
| `ChecklistTemplateCenter.jsx` | 确认入库、发布该版本（禁用 + Tooltip） | 模板列表、上传、解析预览（preview 端点无注解） |

`CustomerDetail` 的「发起管理评估」已是 `isAdminFromStoredIdentity()` 门（管理员恒过
checklist:manage 判定），维持原状。fail-closed：`usePermissions` 加载中 `has()` 返回 false
（与全站口径一致）。

### 3c. 矩阵页（`RolePermissions.jsx`）

- **CUSTOMER 只读列**：grants.CUSTOMER（portal:view）只读展示，`Tooltip`「门户角色：仅门户
  只读权限——后端按角色硬隔离维护，此处只读展示」。不做编辑入口：后端 save 只接受
  ADMIN/USER（400 拒绝 CUSTOMER），假入口比没有入口更糟。
- **report:export 行提示**：`data-testid="report-export-coverage"` 的 ⓘ 提示（Tooltip 全文 +
  行内摘要）：生效范围 = 人工 download/generate/composite 三端点 + Copilot report.generate
  闸门 + 门户下载走 portal:view。
- 说明区更新：前端按钮隐藏覆盖补 checklist:manage；CUSTOMER 列口径一句。

测试：`RolePermissions.test.jsx` 增 4 例（CUSTOMER 列渲染/只读/不联动保存、coverage 提示
存在且唯一）；`ChecklistPages.test.jsx` 增 6 例（各页无权限收敛 + 有权限不误伤 + 下载不受限）。

---

## 门禁结果

- 后端：`mvn -B -ntp test`（本机 JDK 25 需 `-DargLine=-Dnet.bytebuddy.experimental=true`，
  见下方「环境备注」）——0 failures；新增后端测试 12 例（AuditSearchTest 4 +
  AuditControllerEndpointsGuardTest 4 + ReportEndpointPermissionTest 4）全绿，
  既有 AuditControllerAdminGuardTest 3 例回归通过。
- 前端：`npm run typecheck`（exit 0）、`npm run lint`（0 errors，既有 7 warnings 均为
  非本次文件的既有项）、`npm run test`（78 files / **665 tests** / 0 failures，
  基线 638 + 新增 27）、`npm run build`（exit 0）。

## 环境备注（本机复现门禁用）

1. **JDK 25 + Byte Buddy 1.14.19**：Mockito inline mock 在 JDK 25 上报
   `Java 25 (69) is not supported ... set net.bytebuddy.experimental`。CI 用 JDK 21
   （`.github/workflows/ci.yml`）不受影响；本机跑全量需
   `mvn -B -ntp test "-DargLine=-Dnet.bytebuddy.experimental=true"`。
2. **vite build 的 esbuild 临时目录**：本机 `TEMP` 下 esbuild 服务清理临时目录会被
   安全软件短暂锁死（`Access is denied`）。若复现，把 `TMP/TEMP` 指到项目内目录再跑
   （本次即如此通过）；属环境问题，不是代码问题。
