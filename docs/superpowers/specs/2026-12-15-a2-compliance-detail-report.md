# A2 · 合规详情页接入真实数据实施报告

日期：2026-12-15
范围：`web/`（前端页面 + 测试 + ESLint suppressions），未改后端 / scanner 代码
结论：**`ComplianceDetail.jsx` 已删除写死的 mock，按路由 `controlId` 与 `?baseline=` 从真实接口取控制项定义和合规判定；`ComplianceCenter` 进入详情时带上当前基线。**

---

## 一、改动清单（按任务项）

### 1. `web/src/pages/ComplianceDetail.jsx`

- 使用 `useParams()` 的 `controlId` 查找控制项，不再写死 `8.1.4`。
- 基线选择：
  1. 先读 `useSearchParams()` 里的 `?baseline=`；
  2. 没有时调用 `fetchComplianceBaselines()`，取返回列表第一条（当前为 `dengbao_general`）；
  3. 拿到基线后调用 `fetchComplianceControls(baseline)`。
- 控制项定义渲染：`name`、`id`、`severity`、`description`、`evaluation_items`（空数组显示「暂无评估项」）。
- 判定结果：
  - 复用 `ComplianceCenter.jsx` 导出的 `latestCompletedScanId(tasks)` 选最近一次已完成扫描；
  - 有扫描时调用 `checkCompliance(scanId, baseline)`，在返回的 `controls` 中找同 `controlId` 的项取 `status` / `matched_rules`；
  - 没有已完成扫描时不调用 `checkCompliance`，只展示控制项定义，并显示与列表页一致的口径提示「暂无可判定的已完成扫描，仅展示控制项定义」。
- `matched_rules`：真实字段是 `string[]`，非空时逐条列出规则 id；为空时明确显示「暂无匹配规则」。
- 状态处理：
  - loading：顶部 `LinearProgress`；
  - 控制项 / 基线条目 / 合规判定接口失败：`Alert severity="error"` 展示接口返回的可读错误（无消息时用中文兜底文案）；
  - 未知 `controlId`：显示「没有这个控制项：{controlId}」，不出现空白页。
- 保留原有「返回合规中心」按钮与「查看整改建议」按钮；MUI v5 组件、卡片 / Chip / List 的视觉风格沿用原页面。
- 未添加 `/risks` 规则过滤链接：现状 `RiskCenter.jsx` 只支持 URL 的 `?source=` 引擎过滤，`?q=` 未被读取，不具备按 rule 过滤的 URL 参数，因此只列出规则 id。

### 2. `web/src/pages/ComplianceCenter.jsx`

- 新增 `openControl(id)`：进入详情时拼 `?baseline=${encodeURIComponent(baseline)}`，当前选中的基线原样带到详情页。
- 表格行点击与「详情」按钮都改走 `openControl`，其余逻辑未动。

### 3. 测试

- 新增 `web/src/test/ComplianceDetail.test.jsx`（9 个用例）：
  - 从接口渲染真实控制项（非旧 mock 的 8.1.4 入侵防范）；
  - 渲染 `evaluation_items`；
  - `matched_rules` 非空时展示规则 id（`MALICIOUS` / `AI_MALICIOUS`）；
  - `matched_rules` 为空时展示明确空状态；
  - URL 无 `baseline` 时回落到 `fetchComplianceBaselines()` 第一条；
  - 未知 `controlId` 展示「没有这个控制项」；
  - 无已完成扫描只展示定义且不调用 `checkCompliance`；
  - 控制项接口失败展示可读错误；
  - 合规判定接口失败展示可读错误且定义仍可读。
- 更新 `web/src/test/ComplianceCenter.test.jsx`：
  - 新增「进入详情页时把当前选中的基线带在 URL 上」用例（切到金融行业后断言跳转 `/compliance/F1?baseline=financial_2024`）。
  - 原有 `8.1.4 入侵防范` 是基线 fixture 的真实控制项定义，保留；搜索确认旧 mock 文案（`mockControl` / `MALICIOUS_001` / `event-stream@3.3.6` / `建议升级至最新版本`）不再出现在其他断言里。
- `web/eslint-suppressions.json`：删除已失效的 `ComplianceDetail.jsx: no-unused-vars count 1`（原 suppression 对应被删除的未使用 `controlId`，现在已使用；不移除则 `npx eslint src` 因 stale suppression 退出 2）。
- TDD：先写 9 个详情页用例并跑出 9 failed（旧页仍渲染 mock），再实现；实现后 9 passed。

## 二、删除的 mock 字段与原因

| 旧 mock 字段 | 处理 | 原因 |
|---|---|---|
| `relatedFindings: [{ rule, desc, severity }]` | **删除** | `/compliance/check/{scanId}` 返回的控制项只有 `matched_rules: string[]`，没有发现明细数组；该结构是虚构的，保留会误导用户。 |
| `recommendation` | **删除** | 控制项和检查响应都没有该字段，整改建议是编造文案；页面只保留跳转整改草稿的按钮。 |
| 旧 mock 的 `evaluationItems` / `matchedRules` 命名 | 改为真实字段 `evaluation_items` / `matched_rules` | 对齐后端 `ComplianceControlItem` schema 的 snake_case 字段。 |
| 写死的 `8.1.4`「入侵防范」/ `status: 不符合` / `severity: 严重` | 改为按 `controlId` + 基线 + 扫描判定取数 | 路由参数此前完全未使用，任何控制项入口都显示同一份假数据。 |

## 三、测试输出

门禁命令（`web/` 目录，`TMP`/`TEMP` 指向 `web/.cache/tmp`）：

```text
npm run typecheck    → 通过（tsc --noEmit，无输出）
npx eslint src       → 0 errors, 10 warnings（均为既有页面 hooks 依赖告警）
npx vitest run       → Test Files 58 passed (58), Tests 465 passed (465)
npm run build        → vite build 成功，生成 dist/（含 ComplianceDetail-*.js）
```

定向测试：

```text
npx vitest run src/test/ComplianceDetail.test.jsx src/test/ComplianceCenter.test.jsx
Test Files 2 passed (2), Tests 16 passed (16)
```

## 四、关注点

1. **历史扫描 check 404（既有 A3）**：详情页现在把 `/compliance/check` 的失败作为可读错误展示，但若 Spring 将历史 scanned id 映射后 scanner 找不到临时结果，页面会显示服务端错误；这是后端 A3 的遗留问题，前端没有伪造成功状态。
2. **无扫描时的 status**：控制项定义接口本身返回 `status: "未覆盖"`，详情页在无已完成扫描时会展示该定义状态（与列表页口径一致），并附「仅展示控制项定义」说明；判定状态以 `/compliance/check` 返回为准。
3. **基线参数信任 URL**：详情页不请求 `/compliance/baselines` 校验 `?baseline=`，未知基线由 `/compliance/controls` 的 400 可读错误兜底；这避免详情页为校验多打一次接口，但错误文案取决于后端返回。
4. **与 `ComplianceCenter` 的扫描任务请求重复**：详情页独立调用 `fetchScanTasks({ limit: 20 })` 并复用 `latestCompletedScanId`，进入详情会多一次扫描列表请求；按 KISS 保留，未引入全局缓存。
5. **未加 `/risks` 过滤链接**：风险中心当前不支持按规则 id 的 URL 过滤（仅 `source` 参数与本地搜索框），如后续风险中心支持规则过滤，可再在规则列表上补链接。
6. **ESLint suppressions 变更**：只因删除未使用 `controlId` 的旧 suppression 才改 `eslint-suppressions.json`，没有新增 suppression。
