# AI 助手独立页（`/copilot`）实施报告

状态：**已完成**（页面 + hook + 导航/路由接线 + 测试 + 全量门禁四绿）
日期：2026-12-14
范围：仅 `web/`（未触碰后端、`opensca_scanner/`、`docs/` 之外的文件；`components/CopilotDrawer.jsx` **一行未改**）

改动文件：

| 文件 | 性质 |
|------|------|
| `web/src/pages/CopilotPage.jsx` | **新增**（页面：272px 会话栏 + 主区四段） |
| `web/src/hooks/useCopilotChat.js` | **新增**（无 JSX 的对话状态机） |
| `web/src/routes/registry.jsx` | 注册 `/copilot`，`gate: NONE` |
| `web/src/components/navGroups.jsx` | 「AI 助手」由动作项 → 页面项 `/copilot` |
| `web/src/components/Layout.jsx` | 删除动作项分支与 `copilotOpen` 状态；抽屉改回**非受控** `<CopilotDrawer />` |
| `web/src/test/CopilotPage.test.jsx` | **新增**（10 例） |
| `web/src/test/Layout.copilot.test.jsx` | **重写**（4 例：入口现在断言"导航"，不再是"开抽屉"） |
| `docs/superpowers/specs/2026-12-14-copilot-page-report.md` | 本报告 |

未改动：`web/src/components/CopilotDrawer.jsx`、`web/src/api/client.js`、`web/src/test/CopilotDrawer.test.jsx`、
`web/src/test/CopilotActionCard.test.jsx`。

## 1. 布局：与参考产品（CyberStrikeAI `pages/chat/`）逐块对照

```
.chat-page  ==  Box[data-testid=copilot-page]  display:flex; 定高
├─ aside 272px（会话栏）        →  Box[component=aside][data-testid=copilot-conversations]，width:272 flexShrink:0
│    新建 · 列表（标题/时间/条数）· 删除项      →  同结构；当前项 aria-current="page" + MUI selected
│    （窄屏整体不渲染，改由临时 Drawer 呈现）   →  <md 不渲染 aside，头部 IconButton 打开临时 Drawer
└─ main flex:1 min-width:0      →  Box flex:1 minWidth:0
     头部（标题 + 设置）          →  标题「AI 助手」+ 模型 Chip + 新建 + **智能体选择器**
     消息流（含内联审批卡）        →  消息流（15/1.8 正文 + toolCalls 轨迹 + 内联 CopilotActionCard）
     输入区（多个选择器 + 文本域 + 发送）→  文本域 + 44×44 发送键（Enter 发送 / Shift+Enter 换行）
     —                          →  **待确认的动作提案区**（会话级，不随消息流滚走）
```

### 1.1 照抄的部分（这些结构是有价值的，逐块保留）

- 两栏骨架：固定 272px 侧栏 + `flex:1; min-width:0` 主区；整页定高、**每栏各自滚动**
  （会话列表 `overflowY:auto`、消息流 `overflowY:auto`、提案区 `maxHeight:240 + overflowY:auto`）。
- 侧栏三件套：新建、列表、删除；列表项 = 标题 + 相对时间 + 消息条数，当前会话高亮。
- 主区四段顺序：头部 → 消息流 → 提案区 → 输入区。
- 窄屏 `{!narrow && <aside>}` 的判定思路（用 MUI `useMediaQuery` + `theme.breakpoints.down('md')`）。
- "审批卡在消息流里内联"这个交互：提案挂在触发它的那条回答下面，而不是浮在顶部。

### 1.2 有意改掉的部分（以及为什么）

| 参考做法 | 我们的做法 | 原因 |
|---|---|---|
| 执行模式选择器（single / deep / plan_execute / supervisor） | **不做** | 本后端没有"执行模式"概念，加一个选择器就是纯死控件（放上去什么都不会变） |
| （参考页头部的"设置"） | 不做；只放模型 Chip + 智能体选择器 | AI 配置在本应用是独立管理页 `/ai-config`，对话页重复一个入口只会分叉权限口径 |
| 审批卡：标题 + 模式标签 + 工具名 + **通用 JSON 参数（可折叠）** + 批准/拒绝 | 复用 `CopilotActionCard`：**「⚠ 将要执行：<动作名>」+ 影响条数 + 逐条预览（severity/组件/标题）+ 确认执行/取消** | 我们的卡片更严格：让用户看清"会影响哪几条风险"，而不是让用户读 JSON。措辞固定为「将要执行」——卡片出现时数据**还没变**。409/403 由卡片锁定并展示后端原文，页面不重复实现 |
| 会话列表分页 | 一次取 30 条（与抽屉同口径），超出滚动 | 后端 `limit` 参数 + 少一次翻页状态；30 条以内一屏可扫 |
| 会话列表搜索框 | 未做 | 与抽屉的"历史对话"入口保持一致；30 条规模下搜索是死重量 |
| Semi UI | MUI v5 | 本应用技术栈 |
| 参考页是顶级路由的"平铺"页面 | 同一路由层，但整页高度按视口扣掉 Layout 顶栏 | 见 §7 顾虑 1 |

### 1.3 窄屏（< md）与 375px

- `useMediaQuery(theme.breakpoints.down('md'))` 为真时：**不渲染** `<aside>`，头部出现 `IconButton`
  （`aria-label="copilot-sidebar-toggle"`）打开 `Drawer anchor="left"`（宽 272 / `maxWidth:86vw`），
  选中会话后自动关闭。
- 头部 `flexWrap:'wrap'`：375px 下第一行是「菜单 + 图标 + 标题 + 新建」，智能体选择器
  `width:{xs:'100%', sm:224}` 落到第二行整行，不会把标题挤成省略号。
- 输入区：`TextField fullWidth + minWidth:0` + 44×44 发送键，永远一行；页面高度
  `calc(100dvh - 128px)`（xs）/ `calc(100dvh - 96px)`（md+），`minHeight:420`，输入区不会被顶出可视区。

## 2. 页面与抽屉如何共存（不抢同一条会话）

- **抽屉零改动**：`CopilotDrawer.jsx` 未动一行；`Layout.jsx` 里它回到"改造前"的**非受控**形态
  ——`<CopilotDrawer />`，自己渲染右下角悬浮按钮。抽屉用例 `CopilotDrawer.test.jsx` /
  `CopilotActionCard.test.jsx` 全绿（本次未动）。
- **导航不再驱动抽屉**：`navGroups` 里「AI 助手」是页面项（`path:'/copilot'`），`Layout` 的
  `item.action === 'copilot'` 分支和 `copilotOpen` 状态已删除（全仓库再无引用）。
  于是：点导航 = 进页面；点右下角悬浮按钮 = 开抽屉。两个入口语义清晰，不会"点了导航却弹出一个浮层"。
- **会话不互抢**：两个表面各自持有自己的 `conversationId` 与 `messages`：
  - 抽屉里聊的会话 id 只在抽屉里；页面里聊的会话 id 只在页面里。任何一方发问都不会改写对方的进行中上下文。
  - 共享的是**后端会话存储**：页面左侧列表来自 `listCopilotConversations()`，因此抽屉里聊过的会话
    会出现在页面列表里，点开即 `getCopilotConversation(id)` 载入、此后页面就在这条会话上续聊
    （只提交 `conversationId`，不上传历史）。这就是我们想要的衔接：**共享历史，不共享进行中的上下文**。
- **已知边界**（不视为缺陷，记录在此）：
  1. 同一条会话在页面开着、又在抽屉里续聊：服务端是真相源，但页面内存里的消息不会自动同步，
     需要重新点一次该会话才刷新。抽屉定位是"随手问"，不是协同编辑。
  2. 在页面删除当前会话：只清页面这一侧；抽屉若正开着同一条，它内存里的消息仍在（再次发问会由
     服务端按"会话不存在"处理）。这是刻意不做跨组件事件总线的结果——两个表面互不知情，才不会有
     隐藏耦合。
  3. `localStorage['copilot.agentId']` 是**设备级**偏好（不分用户）：同机换账号会沿用上一次选择，
     但只有该 id 仍出现在 `/status` 的 `agents` 里才生效，否则回落到默认智能体。

## 3. `useCopilotChat` 的 API 与数据流

无 JSX、只依赖 `react` 与 `api/client`。返回值：

| 返回项 | 语义 |
|---|---|
| `status` / `unavailable` / `actionsEnabled` | `/status` 原样（附 `checked`）；`unavailable = checked && !available`；`actionsEnabled = !checked \|\| status.actionsEnabled` |
| `agents` / `groupedAgents` / `agentId` / `selectAgent` | 智能体清单、分组（后端 `agentGroups` 优先，否则按 `group` 排序）、当前选择、切换（切换即开新对话 + 落 localStorage） |
| `messages` / `sending` / `error` / `setError` / `send(question)` / `reset()` | 对话主体；`send` 把 `proposedAction` 挂到它所属的 assistant 消息上 |
| `conversations` / `conversationsLoading` / `openConversation` / `removeConversation` / `refreshConversations` | 会话列表与切换/删除 |
| `pendingProposals` / `outstandingProposals` / `recordActionOutcome` / `recordProposalOutcome` | 待确认提案与卡片终态回写 |

- **只调用 `api/client.js` 里已存在的函数**：`getCopilotStatus`、`copilotChat`、
  `listCopilotConversations`、`getCopilotConversation`、`deleteCopilotConversation`、
  `listCopilotActions`、`buildCopilotChatPayload`。没有发明任何接口。
- 请求形态直接复用 `buildCopilotChatPayload`：`{page:'/copilot', resourceType:'none', resourceId:'',
  conversationId, question, agentId}`，**不含 history / content**（历史以服务端为真相源）。
- **`confirmCopilotAction` / `cancelCopilotAction` 刻意不在 hook 里调**：这两个由
  `CopilotActionCard` 内部调用（复用卡片、不改它）。hook 只接收卡片通过 `onOutcome` 回报的终态
  （`done / cancelled / conflict / forbidden / expired`）。若 hook 自己再调一遍确认，就要重写
  busy 锁与 409/403 映射，等于**重复并绕过**卡片——那正是任务里明确禁止的。
- 去重算法与抽屉**同一套**：先收集消息上的 `proposedAction.proposalId`（`inlineProposalIds`），
  再过滤 `listCopilotActions()` 的结果（自身 `seen` 去重 + 过滤内联 id），得到 `outstandingProposals`。
- 智能体默认值：`localStorage` → `status.defaultAgent`（且必须在清单内）→ `agents[0].id`。
  后端把默认角色排在清单最前，故实际与"默认第一个"一致。
- 新会话的首条消息回答落地后刷新一次会话列表（新线程要能立刻出现在左侧）；续聊不刷新。

## 4. 降级矩阵（逐条对齐"不得回归"清单）

| 场景 | 行为 |
|---|---|
| LLM 未配置 / `/status` 请求失败或抛错 | 顶部 warning Alert（沿用抽屉原文「大模型未启用或未配置：请到「AI 大模型配置」…」）+ 空态标题「AI 助手暂不可用」+ 输入框禁用、占位「未配置大模型，暂不可用」；**渲染不抛错**，页面其余部分（会话栏/头部）照常 |
| `status.actionsEnabled === false` | 不请求 `/ai/copilot/actions`、不渲染「待确认的动作提案」区、即使 `/chat` 回了 `proposedAction` 也**不渲染卡片**；消息流正常收发 |
| `status` 尚未返回 | `actionsEnabled` 按开启处理（提案只可能由服务端返回，前端无需预先拦截），避免"状态未到 ⇒ 提案被吞" |
| `/chat` 503 / 502 / 400 | `err.message` 原文进 error Alert（可关闭）；消息列表保留用户那条提问；`sending` 复位，可再次发送 |
| 提案确认 409 / 403 | 完全交给 `CopilotActionCard`：展示后端原文并锁定卡片（409 →「已失效」、403 → 锁定），页面不重复也不绕过 |
| 会话列表 / 提案列表请求失败 | 静默降级（各自空着），不影响对话——列表是辅助信息 |

## 5. 测试

新增 `web/src/test/CopilotPage.test.jsx`（10 例）：

1. 渲染历史会话列表，点击后载入该会话并高亮当前项（`aria-current="page"` + `Mui-selected`）
2. 删除会话需二次确认，确认后调用接口并刷新列表
3. 发送问题后追加用户提问与助手回答，payload 只有 6 个字段（无 history）
4. 回答带 `proposedAction` 时在消息下渲染确认卡片（含 2 条逐条预览）
5. 写动作开关关闭：不渲染卡片与待确认区块、不请求 `/actions`，消息流仍可用
6. 内联提案与待确认列表按 `proposalId` 去重（卡片总数 2，同一条只出现一次）
7. 接口失败时展示可读错误而不是崩溃
8. 默认用后端声明的默认智能体；切换到 `compliance` 后下一次发送带该 `agentId`，并写入
   `localStorage['copilot.agentId']`；重新挂载后仍生效
9. 后端不可达：可读空态 + 输入禁用 + 不请求 `/actions`，不抛错
10. 窄屏（mock `matchMedia` 命中 `max-width`）：`aside` 不渲染，头部按钮打开临时 Drawer 后出现

重写 `web/src/test/Layout.copilot.test.jsx`（4 例）：

1. 工作台分区里有「AI 助手」入口
2. 点击「AI 助手」**导航到 `/copilot`**，且**不打开**抽屉（旧断言"不跳转"已随语义变更废弃）
3. 页面项**计入**导航埋点：`recordNavClick('/copilot', 'AI 助手')`（旧断言"不计入"废弃）
4. 抽屉仍以非受控方式挂载：点右下角悬浮按钮能打开它，且不改变路由

全量门禁（工作目录 `web/`，`$env:TMP`/`$env:TEMP` = `web\.cache\tmp`）：

```
npm run typecheck   → tsc --noEmit，0 error
npx eslint src      → 0 error / 10 warning（全部为改造前既有文件的 react-hooks/exhaustive-deps；
                       新增的 CopilotPage.jsx / useCopilotChat.js / CopilotPage.test.jsx 为 0 告警）
npx vitest run      → Test Files 53 passed (53)；Tests 435 passed (435)，约 104s
npm run build       → ✓ built in 32.91s（仅既有 echarts 分块 >700kB 的提示）
```

基数对照：改造前 52 文件 / 425 例 → 现在 53 文件 / 435 例（+10），0 失败。

## 6. 刻意没做的事 / 后续候选

- **抽屉没有迁到 `useCopilotChat`**（任务明确不做，避免动它的行为）。hook 的注释里写明了：
  抽屉是这套状态机的后续迁移候选者，迁完两边只有一份对话逻辑。
- 会话列表搜索/分页、会话重命名、跨表面实时同步（见 §2 已知边界 1/2）。
- 页面没有"上下文提示词/快捷提问"（抽屉有）：页面是通用问答入口，没有资源上下文，
  没抄参考产品的执行模式，也没有造上下文字段。

## 7. 顾虑

1. **整页高度用视口计算而非 `height:100%`**。`Layout` 的 main 是 `flex-grow + overflow:auto` 的
   可滚动列，百分比高度在 flex 项里解析不稳定（jsdom 里无法验证，真实浏览器也可能塌成 0）。
   因此用 `calc(100dvh - 96px)`（md+）/ `calc(100dvh - 128px)`（xs）+ `minHeight:420`。
   代价：若以后改 Layout 顶栏/面包屑/内边距高度，需要同步这两个常量，否则页面底部会多/少一截。
2. `/status` 会被调用两次（`CopilotPage` 与抽屉各一次；抽屉挂载即请求，与是否打开无关）。
   都是只读且幂等，可接受；若要省一次，可把 status 提到 Layout 或 Context 共享。
3. 页面 `gate: NONE`（不要求先选客户），而后端 copilot 的上下文取数带租户过滤：未选客户时
   若后端返回 403/400，页面会把后端原文作为可读错误展示，不会崩。
4. 智能体偏好是设备级而非用户级（见 §2 边界 3）：多人共用一台机器时会互相影响，但值失效时会安全回落。
