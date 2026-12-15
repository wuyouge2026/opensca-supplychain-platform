# Copilot 动作确认卡片：全动作类型渲染修复报告（2026-12-15）

范围：`opensca/web`（仅前端）。修复 `web/src/components/CopilotDrawer.jsx` 中
`CopilotActionCard` 只适配批次① finding 动作的渲染缺陷。

约束遵守情况：未改动 `web/src/api/client.js`、confirm/cancel 调用、过期/锁逻辑与错误归类；
未触碰 `spring-api/` 与 `opensca_scanner/`；未新增依赖；三个既有 `data-testid`
（`copilot-action-card`、`copilot-action-preview-item`、`copilot-action-result`）全部保留。

## 问题

`/chat` 与 `GET /copilot/actions` 返回的 `proposedAction` 一直包含 `actionId` 与
`summary`（批次②③），但卡片：

1. **从不渲染 `summary`**——用户只能看到动作名与「确认执行」，不知道具体要创建/执行什么；
2. 对所有动作硬编码 finding 文案：`影响 {targetCount} 条（上限 5）`、`已执行：{N} 条风险已标记为该状态`；
3. 预览行只拼 `severity + componentName + title`，新动作的 `{name, code}` 等字段渲染成**空白项目符号**。

## 修复后卡片内容（按动作族）

### 1. 旧 finding 动作（`finding.review` / `finding.retest`）——保持字节级不变

修复前 / 修复后完全一致（无 `summary`，走原 finding 文案）：

```
⚠ 将要执行：风险复核
影响 3 条（上限 5）
动作：标记为「已修复」
项目：支付平台
备注：升级到 2.17.1
• high lodash 原型污染漏洞
• medium axios SSRF 漏洞
• critical jackson-databind 反序列化漏洞
9 分钟后失效    [确认执行] [取消]
```

确认后：`已执行：3 条风险已标记为该状态`（`executedCount ?? targetCount`，原文案）。
唯一差异：`preview` 里渲染不出任何文本的行不再留下空白 `<li>`（无正常载荷受影响）。

### 2. 批次②③动作（报告 / 扫描 / 建档 / 修复建议）

| 动作 | 修复前 | 修复后 |
| --- | --- | --- |
| `customer.create` | `影响 1 条（上限 5）` + 空白 `•`；结果行「1 条风险已标记为该状态」 | summary + `本次执行 1 项` + `• 名称：星海科技  编号：CUST-001`；结果行 `已执行：创建客户（1 项）` |
| `report.generate` | 同上错误文案 + 空白 `•` | summary（含报告类型/格式/扫描前提）+ `项目：#7  报告类型：standard  格式：html、json`（综合报告为 `…  评估作业：#N`）；有 `projectName` 时另有 `项目：支付平台` |
| `scan.create.repo` | 同上错误文案 + 空白 `•` | summary（带并发 429 与白名单提示）+ `项目：#7  仓库：https://git.example.com/a.git  分支：main  预览：否`；有 `projectName` 时另有项目行 |
| `scan.cancel` | 同上错误文案 + 空白 `•` | summary（任务 id/当前状态）+ `扫描任务：#88  状态：RUNNING  项目：支付平台`；结果行 `已执行：取消扫描（1 项）` |
| `project.create` | 同上错误文案 + 空白 `•` | summary + `名称：新项目  客户ID：#3  客户：星海科技`（空 `code` 字段整项跳过，不出现「编号：」占位） |
| `asset.create` | 同上错误文案 + 空白 `•` | summary + `项目：#7  名称：lodash  版本：4.17.21`；有 `projectName` 时另有项目行 |
| `remediation.generate` | 错误文案 + finding 行（无 componentName 时双空格） | summary + finding 形状预览行 `high  原型污染漏洞`（视觉上折叠为单空格）；结果行 `已执行：生成修复建议草稿（1 项）` |

新动作统一规则：

- 顶部标题 `⚠ 将要执行：{actionName}` 不变；
- 有 `summary` 就紧跟在标题下，以正文色/14px/500（`data-testid="copilot-action-summary"`）展示，没有就整行不渲染；
- 范围行由 `影响 N 条（上限 5）` 改为中性的 `本次执行 {targetCount} 项`；
- 成功结果行由 finding 专用的「N 条风险已标记为该状态」改为 `已执行：{actionName}（{N} 项）`。
  这里不重复 summary，因为确认接口只回 `executed/targetCount/results`，卡片已把执行内容贴在确认前。

## 处理的预览行形状（照后端 `CopilotActionService` 实际构造）

| 动作 | 预览行 key（后端方法） | 卡片渲染 |
| --- | --- | --- |
| `finding.review` / `finding.retest` | `{findingId,title,severity,componentName}`（`propose`） | 沿用 `${severity} ${componentName} ${title}` |
| `remediation.generate` | `{findingId,title,severity}`（`proposeRemediationGenerate`） | 同上（`componentName` 为空） |
| `report.generate` | `{projectId,reportType,formats[]}` 或 `{projectId,reportType,assessmentId}`（`proposeReport`） | 字段行：`标签：值` |
| `scan.create.repo` | `{projectId,repoUrl,repoBranch,preview:boolean}`（`proposeRepoScan`） | 字段行；布尔→是/否 |
| `scan.cancel` | `{scanTaskId,status,projectName}`（`proposeScanCancel`） | 字段行 |
| `customer.create` | `{name,code}`（`proposeCustomerCreate`） | 字段行 |
| `project.create` | `{name,code}` + 可选 `{customerId,customerName}`（`proposeProjectCreate`） | 字段行 |
| `asset.create` | `{projectId,name,version}`（`proposeAssetCreate`） | 字段行 |

通用渲染规则：

- 行内有 `findingId` → 按 finding 形状渲染（保持原字符串拼法）；
- 纯字符串/数字行 → 原样展示；
- 其余对象 → 逐个字段 `中文标签：值`，字段间两个空格；`*Id` 值前缀 `#`（如 `项目：#7`）；
- 数组用顿号连接（`格式：html、json`）、布尔为「是/否」、空串/null/对象值跳过；整行都为空则整行不渲染；
- 未收录的字段 key 原样作标签（不丢信息，也不猜结构把 `[object Object]` 摆给用户）。

## 文案分支规则

- `FINDING_ACTION_IDS = {finding.review, finding.retest}` → 旧 finding 文案；
- 其它（含未知）`actionId` → 中性文案，绝不出现「上限 5」「标记为该状态」；
- 向后兼容：旧载荷若没有 `actionId` 且没有 `summary`，仍按 finding 文案渲染（批次①之前没有这两个字段）。

## 测试

先写测试看 RED，再实现（`web/src/test/CopilotActionCard.test.jsx`，+7 例，29 例）：

1. `批次②③动作展示后端下发的 summary`——RED（找不到 `copilot-action-summary`）→ GREEN；
2. `复核动作没有 summary 时不渲染摘要行`——回归保护，修复前后均通过；
3. `建档预览行显示名称与编号，而不是空白项目符号`——RED（`textContent` 为 `''`）→ GREEN；
4. `非复核动作不说「上限 5」，执行后也不说「标记为该状态」`——RED（仍显示上限 5）→ GREEN，并断言 `本次执行 1 项` / `已执行：创建客户（1 项）`；
5. `复核动作的条数与结果文案保持原文案（回归保护）`——修复前后均通过；
6. `报告/扫描/项目/资产的预览行按字段名展示，空值不占位`——循环 5 个动作族，RED → GREEN（含空 `code` 不出现「编号」）；
7. `修复建议沿用 finding 形状预览行，纯字符串行原样展示`——RED（字符串行为空）→ GREEN。

RED 证据：实现前 `29 tests | 5 failed`（失败项为上表 1/3/4/6/7），失败原因均为「找不到 summary / 预览为空 / 仍是上限 5」；
实现后 `29 passed`。

## 门禁输出

`cd web`，`$env:TMP`/`$env:TEMP` = `web\.cache\tmp`：

- `npm run typecheck` → 通过（无输出）。
- `npx eslint src` → **0 errors，9 warnings**；均为既有告警（含本文件未改动的 `handleSend` 的
  `react-hooks/exhaustive-deps`，本次新增代码无告警）。
- `npx vitest run` → **64 文件 / 516 用例全部通过**（基线 509 → 516，+7，0 失败）。
- `npm run build` → 成功（47.81s，产物写入 `web/dist`；vendor-echarts 大 chunk 警告为既有问题）。

## 关注点 / 遗留

1. **scan.cancel / asset.create 的项目信息重复**：summary、顶层 `projectName` 元数据行、预览行的
   `projectName`/`projectId` 会各出现一次。信息正确但略啰嗦；本次不删元数据行（它是批次①既有布局），
   后续可在确认新动作不需要该行时收紧。
2. **结果行不回报新建实体的 id/名称**：确认接口回了 `results`，但卡片只持久化 `targetCount`
   （`outcome.executedCount`）。要在结果行显示「客户 #123 已创建」需把 `results` 一并写进 outcome
   （涉及父级消息状态，超出本次「只改展示」的约束），建议单独做。
3. **`*Id` 一律 `#` 前缀**：当前后端冻结的 id 都是数字；若将来出现 UUID 型 id，会显示 `#uuid`，仅为观感问题。
4. **旧提案无 summary**：批次②③动作的历史提案（若有）现在按 `actionId` 走中性文案；摘要缺失时预览行仍能说明目标。
5. 本工作区 `spring-api/` 两个文件的未提交改动与本任务无关，提交时已排除，未 stage、未提交。
