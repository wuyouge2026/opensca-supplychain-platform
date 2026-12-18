# Spec：工作区 → 会话绑定 + 历史按项目分组 —— 2026-12-18

## 背景：绑定是「装饰」的实证

V36 工具栏已有「工作区」选择器（`CopilotToolbar`），`useCopilotChat.selectWorkspace`
把选择存进 `toolbar.workspace`（localStorage 记忆）并映射为历史列表过滤
`workspaceFilter`；但 `send()`（原 `useCopilotChat.js:390-401`）构造 payload 时只取
页面级 `resourceType='none'` / `resourceId=''`——**选了工作区也从不随请求下发**。
数据库实证：会话 180/181 都以 `resource_type='none'` 落库，尽管选择器显示
「数据安全风险评估」。后果：

- 绑定纯装饰：工作区不进会话行，历史按项目过滤永远为空；
- 用户诉求「每个项目里的会话都展示在项目里」无从谈起。

抽屉（`CopilotDrawer`）自带一份等价发送逻辑（`handleSend` 原 `:789-800`），同样
只发页面级资源字段——两个表面共享同一个缺陷。

## 后端：绑定持久化语义（验证为主，一处补线）

### 持久化路径（既有，本次验证）

- `CopilotController` 把 `ChatRequest.resourceType/resourceId` 透传 `chatWithEvents`
  → `orchestrate`（`CopilotService:1120-1127` 归一化类型，`RESOURCE_TYPES` 含
  `project`；`buildContext` 的 `case "project"` 按 id 取项目数据，租户过滤 404）。
- **新会话**：`orchestrate` 仅在 `active == null` 时调用
  `conversationService.createConversation(page, type, resourceId, asked, …)`
  （`CopilotService:1201-1205`），`CopilotConversationService.createConversation`
  把两列写进 INSERT（`:162-163`）。
- **续聊**：`active != null` 时只走 `appendMessage`（仅 bump `message_count` +
  INSERT 消息行），**不触碰资源两列**——绑定对单条会话不可变；中途换工作区由
  前端开新对话（见下），服务端绝不改绑既有会话。
- 新增 `CopilotServiceWorkspaceBindingTest`（3 用例）锁定以上语义：
  新会话把 `project/69` 原样写进 `createConversation` 且 `contextSummary` 回显
  项目名；续聊带不同绑定（77）也不改绑（`createConversation` 不再被调用）；
  none 语义不回归。

### 列表过滤补线（真正的后端改动）

`GET /ai/copilot/conversations` 原先只收 `limit`、永远走 1 参无过滤查询——服务层
4 参重载 `listConversations(limit, resourceType, resourceId, q)` 早已存在且有完整
测试，但**端点把前端的过滤参数静默丢弃**。前端「工作区」过滤器映射的
`resourceType`/`resourceId` 从未生效。

修复（`CopilotController.listConversations`）：新增 `resourceType`/`resourceId`/`q`
三个可选 `@RequestParam`；任一非空 → 逐字透传 4 参重载；全空 → 保持 1 参旧口径
（SQL 形状与改造前逐字一致，存量测试不受影响）；历史关闭仍返回空列表不读库。
新增 `CopilotControllerConversationsTest`（4 用例）：透传 / 部分过滤 / 无参数旧
口径 / 历史关闭不读库。

## 前端：payload 修复 + 分组 + 可见性

### send() 绑定（THE fix）

`useCopilotChat.send`：`toolbar.workspace` 非空 → payload 发
`resourceType:'project'` + `resourceId: workspace`（覆盖页面级 none/''）；为空 →
页面级值（行为与改造前一致）。附件路径（`streamCopilotChatUpload`）与流中断降级
路径（`copilotChat`）共用同一 payload，天然一致。`CopilotDrawer.handleSend` 同一
口径修复。测试：`useCopilotChat.workspace.test.js`（9 用例）、
`CopilotDrawer.workspace.test.jsx`（5 用例）——覆盖流式/附件/降级三通路、
未选回退、切回「不绑定」回退、续聊绑定不漂移。

### 绑定不可变规则（continuation guard）

约定：**一条会话的绑定在创建时确定，此后不可变。**落点在前端——
`selectWorkspace`（hook `:496-504`）切换工作区时清空 `messages`/
`conversationId`，下一条消息以新绑定开**新会话**（抽屉的工具栏
`onWorkspaceChange` 同一行为）。测试断言：会话进行中切换工作区 →
`conversationId` 立即清空、下一问 payload `conversationId=null` 且绑定新项目
（hook + 抽屉两处用例）。后端测试反向佐证：续聊带不同绑定也不改绑。

### 历史按项目分组（核心诉求）

纯函数 `web/src/utils/copilotHistory.js` → `groupConversationsByProject(conversations,
projects)`：`resourceType==='project'` 的会话按 `resourceId` 归组，其余（none/
finding/scan/缺失）归「未绑定」组（`UNGROUPED_PROJECT_KEY = '__ungrouped__'`）；
组标题取自工作区清单的 id→name 映射，缺失回退 `项目：#id`，永不渲染空标题；
组序 = 组内最新会话 `updatedAt` 倒序（最活跃项目在最前），「未绑定」固定最后；
组内保持服务端顺序（updated 倒序）。时间非法按最旧处理不抛错。
测试：`copilotHistory.test.js`（9 用例）。

两个表面渲染分组（`ListSubheader` 组标题 + 组内行；行 aria/testid 逐字保留，
删除/进入动作不变）：

- `CopilotPage.ConversationList`：抽取 `ConversationListItem`，`useMemo` 分组；
- `CopilotDrawer` 历史视图：同函数分组。

**过滤器与分组组合**：工作区过滤（后端 `resourceType/resourceId` 参数）先裁剪
列表，分组对已过滤列表只产出该项目组（或仅剩「未绑定」组）——无需后端分组
端点。测试：`CopilotPage.workspaceGroups.test.jsx`（4 用例）、
`CopilotDrawer.workspaceGroups.test.jsx`（3 用例）。

### 绑定可见性（小项）

选了工作区时，页面与抽屉的空态出现提示行
`当前会话将关联到项目：<项目名>`（testid `copilot-workspace-binding-hint`），
项目名缺失回退 `#id`；「不绑定」时隐藏。测试：
`copilotWorkspaceBindingHint.test.jsx`（4 用例）。

## 不改的东西

- `CopilotToolbar`：受控组件语义不变（取值与回调全由父级持有）；
- `selectWorkspace` 的「切换即开新对话」行为保持原样（规则正是要锁定它）；
- 会话行字段、行内动作 aria/testid、`buildCopilotChatPayload` 键集、
  服务层 `listConversations` 4 参重载、`CopilotService` 编排——零改动；
- `opensca_scanner/`、docker/重启——按指示未触碰。

## 测试输出

| 门 | 命令 | 结果 |
| --- | --- | --- |
| 后端全量 | `mvn -B -ntp test`（JAVA_HOME=jdk-21.0.13.1+2） | `Tests run: 1144, Failures: 0, Errors: 0, Skipped: 4`（1137 → 1144，+7 新用例，BUILD SUCCESS） |
| eslint | `npx eslint src` | 0 errors（8 pre-existing warnings，均在未触碰文件） |
| typecheck | `npx tsc --noEmit` | 0 errors |
| vitest 全量 | `npx vitest run` | **86 files / 717 tests / 0 failures**（80/683 → 86/717，+34 新用例） |
| build | `npx vite build` | ✓ 12707 modules, built in 25.18s |

构建备注：首次 `vite build` 在用户级 `%TEMP%` 出现 esbuild 临时文件
`Access is denied`（清理期环境问题，12707 个模块已全部转换成功）；用项目本地
临时目录重跑即绿，非代码问题。

## 遗留（明确不做 / 后续候选）

- 分组标题的中文排序、历史「按项目」的后端聚合端点——客户端分组已覆盖当前
  30 条列表规模，YAGNI；
- 「未绑定」会话批量补绑（迁移工具）——旧数据按「未绑定」组展示即可；
- 抽屉迁移到 `useCopilotChat`（hook 头注释既定方向）——本次只对齐 payload
  语义，不动状态机。
