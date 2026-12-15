# P2/P3 前端批次实施报告（2026-12-15）

范围：`opensca/web`（仅前端）。三个后端已就绪特性的前端接入。未改动 `web/src/api/client.js`，未触碰后端，未新增依赖。

## Feature 1 — 风险中心切服务端分页

**改动**
- 新增 `web/src/api/findingSearch.js`：
  - `searchFindings(filters)` → `GET /findings/search`（camelCase 过滤参数：`page`/`pageSize`/`projectId`/`severity`/`status`/`scanTaskId`/`customerId`/`assetId`/`keyword`；空值不进 query；白名单键防误传）；返回归一化为 `{items, total, page, pageSize}`（缺失兜底 `[]`/`0`）。
  - `fetchFindingsSummary(filters)` → `GET /findings/summary`（只传 `projectId`/`customerId`）。
  - 错误归一化与 `portal.js`/`score.js` 同口径（中文可读消息提 `err.message`，保留 `status`）。
- `web/src/pages/RiskCenter.jsx`：
  - 主列表由全量 `fetchFindings` 切到 `searchFindings`：`page` 1-based、`pageSize` 默认 20，MUI `TablePagination`（`rowsPerPageOptions` 10/20/50/100/200，与后端 clamp 200 对齐；`getItemAriaLabel` 自定义「下一页/上一页」）。
  - 关键词/严重程度/状态过滤改交服务端；severity 在请求前做中文标签→英文码映射（极危→critical 等，后端 `/findings/search` 的 severity 用英文码）。引擎来源（source）与 VEX 状态没有对应服务端参数，保留为当前页内的客户端过滤（页面注释已说明）。
  - 统计卡改由 `/findings/summary` 驱动：极危/高危/中危/低危 + 新增「信息」桶（`RISK_COLORS.info`，卡片栅格允许）+ 新增「未关闭」（`open` = 未关闭总数）。summary 拿不到时各卡显示 `--` 而不是伪装 0（与 VEX 双口径卡同一原则）。
  - 筛选变化回到第 1 页（同一事件内批量 setState，只触发一次请求）。
  - 旧的全量 `GET /api/findings` 及 `client.js` 中的 `fetchFindings` 未动，其他页面不受影响。

**端点**：`GET /api/findings/search`、`GET /api/findings/summary`

## Feature 2 — 用户管理：客户绑定/解绑 UI

**改动**（`web/src/pages/SystemSetting.jsx`）
- `ROLE_LABEL`/`ROLE_CODES` 扩展 `CUSTOMER: '客户用户'`，新建表单与编辑角色弹窗均出现该选项。
- 客户列表经 `fetchCustomers()`（既有 client.js 导出，未改 client.js）加载；加载失败不拦住用户管理，下拉只留「不绑定」并在 caption 显示原因。
- 新建表单新增「绑定客户（可选）」Select：空 = 不绑定（请求体不带 `customerId` 键）；选择了才随 `POST /system/users` 提交。
- 用户行新增「绑定客户」列（绑定的显示 `客户: 名称`，按 id 从客户列表解析；未绑定显示「未绑定」）与「绑定客户/改绑客户」操作，弹出绑定编辑 Dialog：
  - 显示当前绑定（客户名或「未绑定」）；改绑 → `PUT /system/users/{id}` 只传 `customerId`；
  - 解绑按钮 → 只传 `clearCustomer: true`（永不与 `customerId` 同传，规避后端 400 互斥校验）；成功提示「已解除客户绑定」（幂等）。
  - 自己的行：解绑按钮禁用并提示「后端会拒绝自解绑：请由其他管理员操作」；未绑定用户的解绑按钮同样禁用（无可解绑项）。
  - 后端 400 的中文可读消息在绑定弹窗内以 Alert 原样回显，弹窗保留。
- 技术细节：MUI `Select` 的 `aria-label` 须经 `inputProps` 传入（直接 prop 不生效）。

**端点**：`GET /api/customers`（读）、`POST /api/system/users`（建，带可选 `customerId`）、`PUT /api/system/users/{id}`（`customerId` 改绑 / `clearCustomer: true` 解绑）

## Feature 3 — 统一评分历史趋势卡

**改动**
- `web/src/api/score.js` 新增 `fetchProjectRiskScoreHistory(projectId, limit=10)` → `GET /projects/{id}/risk-score/history?limit=`；`items` 归一化为数组（空 = 无快照，不是错误）。
- `web/src/pages/ProjectDetail.jsx` 评分卡内新增「风险分趋势（越高越危险）」区块（`data-testid="risk-trend"`）：
  - 最近 10 条快照按「MM-DD HH:mm 分数 等级 + 技术/管理分」紧凑行渲染（自带 `formatTrendTime`，无图表库）；
  - 无快照 → 细微「暂无历史」caption；历史接口失败 → 只在趋势处降级为错误消息 caption（`queryByTestId('risk-trend-error')` 保持为空，主评分卡不受影响）；趋势独立 useEffect 加载。

**端点**：`GET /api/projects/{projectId}/risk-score/history?limit=10`

## 测试

新增/更新（全部先写测试、看 RED 再实现）：
- 新增 `web/src/test/findingSearch.api.test.js`（6 例）：query 组装/空值跳过、返回归一化、错误消息与 status。
- `web/src/test/RiskCenter.test.jsx` 改造 + 新增（17 例）：mock 从 `fetchFindings` 迁移到 `searchFindings`/`fetchFindingsSummary`；新增分页（下一页带 `page=2`）、筛选回第 1 页（severity 转英文码）、统计卡由 summary 驱动、summary 失败显示 `--`、空态与加载失败保留。
- `web/src/test/SystemSetting.test.jsx` 新增 7 例（20 例总数）：CUSTOMER 选项与绑定下拉、创建带 `customerId`/不带键、改绑只传 `customerId`、解绑只传 `clearCustomer`、400 消息回显、自解绑禁用、未绑定解绑禁用。
- `web/src/test/ProjectRiskScore.test.jsx` 新增 3 例（7 例总数）：趋势行渲染（MM-DD HH:mm）、无历史「暂无历史」、历史接口失败不影响主评分卡。

## 门禁输出

`cd web` 下依次执行（`$env:TMP/$env:TEMP` = `web\.cache\tmp`）：

- `npm run typecheck` → 通过（无输出）。
- `npx eslint src` → **0 errors**，9 warnings（全部为未触碰页面的既有 `react-hooks/exhaustive-deps` 警告；本次触碰的 5 个文件无任何告警）。
- `npx vitest run` → **64 文件 / 509 用例全部通过**（基线 487 → 509，+22）。
- `npm run build` → 成功（34.9s；vendor-echarts 大 chunk 警告为既有问题）。

## 提交

- Feature 1/2 的文件被并行流程以 `53d5f910` 收入（内容与本次工作树一致，经 `git diff HEAD --stat` 验证为零差异）；本批次的 Feature 3 余量（`api/score.js`、`pages/ProjectDetail.jsx`、`test/ProjectRiskScore.test.jsx`）+ 本报告以 `feat(web): …` 单独提交。

## 关注点 / 遗留

1. **VEX 与引擎过滤仍是客户端口径**：`/findings/search` 没有 `vexStatus`/`source` 参数，这两个下拉只过滤当前页数据；统计口径（`EnginePanels` 计数）也随之只反映当前页。若需要全量口径，需后端补参数。
2. **关键词搜索逐键触发请求**：搜索框每敲一键都会带 `keyword` 重新请求第 1 页（无防抖）。当前数据量可接受，后续可加 300ms 防抖。
3. **summary 桶语义变化**：severity 卡从「当前列表计数（含已关闭）」变为「全量未关闭计数」；新增「未关闭」卡帮助对齐口径，未单独加「unknown」卡（后端有 unknown 桶，页面未展示）。
4. **状态过滤的取值集合沿用前端 `STATUS_COLORS` 键**（open/confirmed/…），按既有约定原样传给后端；若后端对 status 拼写另有约束需联调确认。
5. 并行提交流程把本批次部分文件提前收入 `53d5f910`，commit 划分不纯粹（该提交同时含 Dockerfile/compose 变更），但内容经逐文件比对无差异。
