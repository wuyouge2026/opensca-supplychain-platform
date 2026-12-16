# Copilot SSE 流式 + 过程时间线（批1-B）— 2026-12-16

批次1-B 的实现与契约说明。所有者：copilot-streaming-frontend 子代理；并行批1-A（技能机制）不重叠。

## 1. 端点与事件契约

### `GET /api/ai/copilot/chat/stream`（新增，SSE）

- `produces = text/event-stream`；鉴权与 `/chat` 完全一致（同一 `AuthInterceptor` 前缀规则 + `@NoPermissionRequired`，登录必选，租户归属在编排内逐资源判定）。
- **GET + 查询参数**（不是 POST body）：与浏览器原生 `EventSource` 兼容；前端实际用 `fetch + ReadableStream`（可带 Bearer 头与 POST —— 两者都支持，服务端按 GET 语义实现，POST 客户端把同样参数放查询串即可）。参数与 `/chat` 请求体同构：`page / resourceType / resourceId / conversationId / question / agentId`，另加 `timeoutMs`（默认 120000，上限 300000，超出收敛到上限）。
- 校验与 `/chat` 逐字节一致（问题长度上限 2000、resourceType 白名单、限流 20/min、LLM 未配置 fail-closed 503）；校验失败以异常结束（Spring 把它作为 HTTP 错误返回，此时流尚未建立）。

### 事件（每条 `event: <kind>` + `data: {json}`，`kind` 恒为 JSON 首键）

| kind | 载荷 | 时机 |
|---|---|---|
| `phase` | `{phase: "thinking"}` / `{phase: "answer"}` | 编排开始；最终答案发出前 |
| `tool_call` | `{tool, args(已掩码)}` | 每次执行只读工具前（结构化与文本兜底两条通路同口径） |
| `tool_result` | `{tool, ok, rows?, error?, durationMs}` | 工具执行后；`durationMs` 是本轮 scanner 往返的真实耗时 |
| `answer_delta` | `{text, final: true}` | **一次性全文**（见 §2） |
| `done` | `{conversationId, model, toolCalls, durationMs, process?, proposedAction?}` | 收尾；前端据此关闭 streaming、渲染卡片。`durationMs` 为毫秒整数（**可为 0**：mock/极速上游同毫秒完成时 `System.currentTimeMillis()` 差值为 0，不是缺陷） |
| `error` | `{message}` | 编排或发送中途异常（控制器发出后 `completeWithError`） |

`proposedAction` 只出现在 `done` 里（动作提案是终态）；`process` 是服务端封顶后的最终时间线（前端按它收口本地 timeline）。

## 2. 实时 vs 收尾 delta（如实声明）

- **实时的**：`phase` / `tool_call` / `tool_result`（每次工具往返立刻推送）。
- **非实时的**：`answer_delta` 是**收尾一次性全文**。原因：Spring 侧调 scanner 的
  `ScannerBusinessClient` 只有阻塞式 `postMap`（`GET/POST/PUT` + 完整响应体），**没有流式上游**；
  LLM 网关的增量输出在 scanner 内部被聚合后整体返回。本文档不做"逐字实时"的虚假声明；
  若将来 scanner 提供流式内部接口，只需在 `orchestrate` 的答案落点改为逐段 emit，前端无需改动
  （`answer_delta` 已按拼接语义处理）。
- 前端体验对策：答案文本按 delta 拼接渲染（当前为一次到位），工具阶段实时可见，
  用户在长工具往返期间有明确的进度反馈。

## 3. 持久化（V35）

- 迁移 `db/migration/V35__copilot_process_timeline.sql`：
  `copilot_message` 增 `process_json MEDIUMTEXT NULL`、`duration_ms INT NULL`；回滚脚本
  `db/rollback/V35__copilot_process_timeline.rollback.sql`（DROP 两列，含备份提示与回退顺序说明）。
- 写入路径：`CopilotService.orchestrate` 收尾处（与 assistant 回答**同一次** `appendMessage` 调用，
  `CopilotConversationService.appendMessage(5参重载)`）。时间线只随 assistant 消息写入；
  user 消息两列为 NULL。写入前 `capTimeline` 裁剪到 **200 条**（服务层兜底 + 编排层同口径）。
- 条目形状：`{t, kind: thinking|tool_call|tool_result|answer, tool?, summary?, ok?, rows?, durationMs?, error?}`。
  `summary` 是掩码后参数的 `k=v` 摘要（凭据键已替换为 `***`）；不带结果正文（数据最小化，
  与"对话正文存 content、过程存 process_json"的边界一致）。
- 读路径：`GET /api/ai/copilot/conversations/{id}` 的每条消息附带 `process`（数组；NULL/非法 JSON/
  无 kind 的脏数据 → 不含该键）与 `durationMs`；旧消息（V35 前）自然没有这两个键，前端据此不渲染折叠条。

## 4. 前端

- `web/src/api/copilotStream.js`：`fetch` POST（同 payload、Bearer 头）+ `ReadableStream` 行缓冲解析
  （跨块事件拼接；`event:` 行/注释/非 JSON data 行跳过；非 2xx 抛带 status 的错误）。
  经 `client.js` re-export，单一网络入口。
- `useCopilotChat.send`：流式通路（事件实时进 `timeline`、`answer_delta` 拼接答案、`done` 落
  proposedAction/conversationId/process 收口）→ 流中断或零事件时**降级**调用旧 `POST /chat`，
  保留已到达的 timeline + 错误提示「流式通道中断，已用普通方式完成本次回答」；两边都失败才报
  「暂时不可用」。消息形态 `{role, content, streaming?, timeline, toolCalls, proposedAction, durationMs?}`。
- 渲染（`CopilotPage` + `CopilotDrawer` 共用 `CopilotTimeline` 组件）：
  - 流式中：内联实时时间线（`思考中…` / `调用工具 findings.stats（projectId=3）` /
    `工具完成 · 522 条 · 210ms` / `回答生成（N 字）`），最新条目高亮（`copilot-timeline-current`）；
  - `done` 后：流式时间线卸载，action 卡片只在此刻渲染（复用现有 `CopilotActionCard`，未改）；
  - 刷新后：持久化 `process` 时间线渲染为折叠条（`处理过程 · N 步 · X.Xs ▼`），默认折叠、点击展开；
  - 旧消息无 `process` → 不渲染折叠条（向后兼容）。

## 5. 参数掩码（服务端）

`CopilotArgsMasking.mask`：键名（不区分大小写）含 `key|token|secret|password` 的值一律替换为 `***`，
递归处理嵌套 Map/List，其余键值原样保留（LinkedHashMap 保序）。SSE 的 `tool_call.args` 与
持久化时间线的 `summary` 共用该掩码——凭据类值在两条通路都不出现。

## 6. 测试

- 后端（JUnit 5 + Mockito + AssertJ，纯单元，无 Spring 上下文，与仓库口径一致）：
  - `CopilotStreamOrchestrationTest`（7）：无工具/工具轮的事件顺序、掩码（SSE + 时间线）、
    时间线持久化与耗时、`/chat` 与流式响应键一致性（旧端点字节兼容）、200 封顶、空回答兜底。
  - `CopilotControllerStreamTest`（4）：请求字段透传、emitter 回调注册、编排异常 → `completeWithError`、
    生产构造器走虚拟线程异步（端点不被编排阻塞）、`eventJson` kind 首位。
  - `CopilotArgsMaskingTest`（5）：凭据键掩码、大小写/子串、非凭据键保留、嵌套递归、null 安全。
  - `CopilotConversationProcessTest`（5）：时间线随 assistant 落库、user 不带、500→200 裁剪、
    详情 DTO 回放 process/durationMs、NULL/非法 JSON 宽容。
  - `CopilotProcessTimelineMigrationTest`（3）：V35/回滚 SQL 文本口径。
- 前端（vitest + @testing-library/react，真实断言）：
  - `copilotStream.api.test.js`（6）：多事件顺序解析、跨块缓冲、event/注释行不产生事件、
    非 JSON data 跳过、非 2xx 抛错、fetch 带同一 payload + Bearer、流中断保留已交付事件并上抛。
  - `useCopilotChat.stream.test.js`（8）：timeline 实时构建、answer 拼接、proposedAction 只在 done、
    中断降级（timeline 保留 + 错误提示）、旧响应形状兼容、done.process 收口、历史回放带 timeline、
    旧消息兜底空数组。
  - `CopilotPage.stream.test.jsx`（5）：实时时间线渲染与最新阶段高亮、答案随增量出现、
    done 后卡片、持久化折叠条默认收起/可展开、无 process 不渲染、降级可见。

## 7. 已知边界

- 本地（无 Docker）跳过 Testcontainers 用例（既有行为）；全量后端门禁在 CI（JDK 21）口径下执行。
- `tool_result.durationMs` 是 Spring→scanner 的往返耗时（含网络），不是 LLM token 级耗时。
- SSE 网关/代理的缓冲行为取决于部署（nginx 需 `proxy_buffering off`），已在事件帧中避免依赖
  `event:` 行（前端只认 `data`），降低中间层破坏面。
