# AI 助手输入栏五能力升级——对齐 CyberStrikeAI 对话界面

日期：2026-12-16
参照：CyberStrikeAI 对话页截图红框（单代理▾ / 默认工作区▾ / 默认▾ / 角色选择 / maggie-auto▾）+《对话功能与技能调用逻辑分析.md》
实现：`90fe4244`（V36+历史过滤）→ `1ca402a7`（模型通道）→ `098eea6a`（HITL）→ `55c4459e`（编排三参）→ `faf71f4c`（前端工具栏）→ `2a37e9fa`（spec）

---

## 五字段对照与实现

| CyberStrikeAI 红框 | OpenSCA 实现 | 状态 |
|---|---|---|
| 单代理 ▾（编排模式） | **编排模式**：单代理（默认）/ 深度委派（deep）。deep = 主代理多注册 `task` 工具（agentId+instruction），子轮=目标角色嵌套工具循环（独立 3 轮、深度封顶 1、无 task/无动作协议、结果 ≤4KB 摘要回灌）；SSE 以 `task.sub:<agentId>` + `nested:true` 展平；审计 `COPILOT_TASK_DELEGATED{agentId,toolCalls,durationMs}`；白名单 {risk,scan}；V36 `copilot_conversation.orchestration` 持久化（续聊以会话为准） | ✅ 实测：task 工具真调用，委派 scan 助手查扫描 129 状态并转述（审计 toolCalls=2, 8.3s） |
| 默认工作区 ▾ | **工作区绑定**：listConversations 补 `resourceType/resourceId/q` 过滤；工具栏项目绑定选择器（resourceType=project），历史列表同款过滤；会话级绑定（非工作区实体，如实声明） | ✅ 实测参数被接受（端点 200，既有未绑定会话不在过滤集） |
| 默认 ▾（人机协同） | **HITL 开关**（逐请求 hitl，默认开=全确认）：关闭时安全清单动作 `report.generate / remediation.generate / scan.cancel / finding.review` 提案后自动确认一次（复用 confirm 同一执行/权限/审计路径，审计带 `autoConfirmed:true`）；**硬底线**：scan.create.repo/upload、customer/project/asset.create、finding.retest 任何模式都需确认 | ✅ 实测：hitl=false 下 report.generate 提案自动 EXECUTED，审计含 `autoConfirmed:true` |
| 角色选择 | 既有 10 角色从页头**收进共享 `CopilotToolbar`**（Drawer/Page 同组件，带角色描述） | ✅ 组件化完成，前端测试覆盖 |
| maggie-auto ▾（模型通道） | **模型通道**：`system_config` 键 `ai.copilot.model_channels`（JSON 数组，主通道=首个 enabled）；chat 带 `channelId` 走对应 endpoint/model（回退全局配置；无效通道可读 400 不静默回落）；apiKey 视图/审计/日志/SSE 恒 `***`；审计 `COPILOT_CHANNEL_USED{channelId,model}` 无密钥；SystemSetting JSON 编辑器管理 | ✅（接线说明见下） |

## 已知限制（如实）

1. **通道实际生效的最后一跳**：endpoint/model 解析、校验、审计、UI 全就绪，但选中通道写回 scanner 读取的配置源需 scanner 侧配合（本次禁改）——spec 已声明
2. 工作区是会话级绑定 + 历史过滤，非工作区实体
3. HITL 安全清单是代码常量（管理端可配未在此版本）
4. deep 模式委派由模型裁量（是否调用 task 由问题语义决定，提示词已引导）

## 门禁

| 项 | 结果 |
|---|---|
| 后端 | **1038 run / 0 failures / 4 skipped**（993 → +45） |
| 前端 | **75 文件 / 599 测试 / 0 失败**（583 → +16），typecheck/eslint/build 全绿 |
| 部署 | spring-api healthy，V36 已应用；web dist 即时生效 |
| 实测 | 历史过滤 200 / HITL 自动确认（审计 autoConfirmed）✅ / deep 委派（审计 taskCalls=2）✅ |
