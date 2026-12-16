# Copilot 工具栏升级规格（V36，2026-12-16）

> 对齐参考 UI（CyberStrikeAI）：Copilot 输入栏上方新增一行工具栏，含 **编排模式 / 工作区 /
> 人机协同 / 角色 / 模型通道** 五个字段。后端 `spring-api/` + 前端 `web/` 全栈落地；
> 不触碰 `opensca_scanner/`。

## 五字段契约

### 1. 编排模式（Orchestration mode）— 新能力

- 取值：`single`（单代理，默认，与改造前行为逐字节一致）| `deep`（深度委派）。
  **不做** plan_execute / supervisor。
- 传输：`POST /chat` 与 `POST /chat/stream` 的 body 带 `mode`；GET `/chat/stream` 带查询参数
  `mode`；multipart `/chat/upload` 的 meta 带同名字段。缺省 `single`。
- **持久化**：V36 迁移为 `copilot_conversation` 新增
  `orchestration VARCHAR(16) NOT NULL DEFAULT 'single'`（含对称回滚脚本）。新会话首问把声明的
  mode 写入该列；**续聊一律以会话持久化值为准**（请求 mode 不覆盖），一条会话内模式不漂移。
- **deep 模式（最小实现）**：
  - 白名单 `DEEP_MODE_AGENTS = {risk, scan}`（`/status` 以 `deepAgents` 下发）；
    其余角色忽略 mode（按 single 执行，不报错）。
  - deep 生效时主代理多注册一个内部工具 `task`（参数 `{agentId, instruction}`；
    agentId 必须是 10 个已知角色之一，instruction 自由文本）。
  - 执行 `task` = 以目标角色的提示词与工具清单跑一轮**嵌套、有预算**的工具循环：
    - 子轮自己的工具轮数上限 `SUB_AGENT_MAX_TOOL_ROUNDS = 3`（独立计数，主代理仍 3 轮）；
    - **depth cap 1**：子代理的工具清单不含 `task`，不能再转委派；
    - 子代理只做只读查询（动作协议不注入，`propose` 不会被调用）；
    - 子轮结果以 ≤4KB 摘要（`truncateTaskSummary`）回灌主代理；
    - 总 wall-clock 由既有 SSE `timeoutMs` 旋钮兜底，编排不设新超时。
  - SSE：子轮的每次工具调用以 `tool_call {tool:"task.sub:<agentId>", nested:true}` 与对应
    `tool_result`（同样 `nested:true`）展平进同一时间线；前端时间线按泛型条目渲染，无需改动。
  - 审计：`COPILOT_TASK_DELEGATED {agentId, toolCalls, durationMs}`（不记 instruction 正文）。
- 前端：工具栏「编排模式」选择器（单代理/深度委派）；当前角色不在白名单时禁用 + tooltip
  「深度委派仅支持风险评估助手与扫描诊断助手」。

### 2. 工作区（Workspace / 资源绑定）— 既有数据之上的 UI

- 后端：`GET /ai/copilot/conversations` 新增过滤参数 `resourceType` / `resourceId` / `q`
  （标题 LIKE，两侧通配）。可选 AND 组合；`tenant_id + user_id` 隔离条件永远在最前。
- 前端：工具栏「工作区」选择器列出用户最近项目（`fetchProjects`），选择映射为
  `resourceType='project', resourceId=<id>`；「不绑定」恢复无绑定语义。绑定影响两处：
  新会话按页面上下文照旧、历史列表按所选工作区过滤（`listCopilotConversations(limit, filters)`）。
- **如实声明**：这是**会话级资源绑定 + 列表过滤**，不是完整的「工作区」实体（无工作区表、
  无成员共享、无跨会话聚合视图）。

### 3. 人机协同（HITL）— 新能力，逐请求

- 传输：`hitl` 布尔随每次请求下发（body / GET 参数 / meta）；**逐请求生效，不持久化**
  （无状态最安全）。缺省 `true` = 现行为：写动作一律「提案 → 用户确认」。
- `hitl=false` 语义（`CopilotActionService.propose(..., hitl)`）：
  - 动作在**安全清单** `HITL_AUTO_CONFIRM_ACTIONS` 内时：提案落库后**立即自动确认一次**
    ——复用 `confirm()` 的同一执行路径（权限重判、冻结参数自检、事务、审计全部一致，
    不重写第二份执行逻辑），返回 `{executed:true, autoConfirmed:true, targetCount, results}`；
    审计 detail 带 `autoConfirmed:true`（`confirm` 内经 ThreadLocal 旗标写入，
    人工确认路径绝不出现该键）。
  - **安全清单（恰好四个）**：`report.generate`、`remediation.generate`、`scan.cancel`、
    `finding.review`。选择依据：产物可追溯/止损类/复核本就是人工判断的表达。
  - **硬底线（无论 hitl 与否都必须人工确认）**：`scan.create.repo`、`scan.create.upload`、
    `customer.create`、`project.create`、`asset.create`、`finding.retest`。
    清单与硬底线交集恒为空（`CopilotActionServiceHitlTest` 钉死）。
  - 自动确认失败（409 过期/并发、403 权限降级）不吞：异常上抛，提案行保持 PENDING，
    与人工点确认的失败表现一致。
  - `skill_script` 执行不受影响（本就由用户显式决策直接执行）。
- 前端：工具栏开关（默认开）；关闭时显示警示色提示
  「⚠ 部分安全动作将自动执行（报告/建议/取消扫描/复核）」。

### 4. 角色（Agent）— 既有选择器收进工具栏

- `/ai/copilot/status` 的 `agents`（10 角色）+ `agentGroups` 照旧下发；
  工具栏的「角色」下拉按组渲染（分析类/处置类/运维类），Drawer 与 CopilotPage 共用
  同一 `CopilotToolbar` 组件（testid 一致：`copilot-agent-select` / `copilot-agent-<id>` /
  `copilot-agent-group-<gid>`）。
- 切换角色仍按既有语义：切换即开新对话（上下文不漂移）。

### 5. 模型通道（Model channel）— 新能力，read-mostly

- 存储：`system_config` 键 `ai.copilot.model_channels`（JSON 数组
  `[{id, name, endpoint, model, apiKey?, enabled}]`；**首个 enabled 通道 = 主通道**）。
  **不走迁移**（V36 只含会话列）。请求/视图字段名是 `model_channels`。
- 管理（v1）：AI 大模型配置页新增「模型通道」卡片——JSON 文本域 + 客户端预检
  （JSON 形状 / id 唯一 / name-endpoint-model 必填 / endpoint http(s)），服务端
  `AiConfigService.update` 再做同一套 fail-closed 校验（坏配置整体拒绝不半存，
  64KB 防呆上限，`enabled` 缺省 false）。
- **掩码**：视图（`read()` 的 `model_channels`）里 `apiKey` 恒为 `***`——不区分「已配置/
  未配置」，不给爆破信号；密钥明文绝不回显、不进审计、不进日志。前端约定：编辑时
  apiKey 含 `***` 表示「保持原值不变」。
- 运行时：`AiConfigService.resolveChannel(channelId)` 按 id 返回
  `{endpoint, model, apiKey}`；通道缺失/停用/未配置返回 `null`（调用方回落全局默认配置）；
  通道存在且启用但未配 apiKey 时密钥回落全局 `llm_api_key`（常见部署：换供应商端点 +
  同一家密钥不通用时由管理员显式为通道配 key）。
- 对话链路：`channelId` 随请求下发（body/GET/meta）；服务端解析失败给**可读 400**
  （「所选模型通道不可用（不存在或已停用）」，绝不静默回落——静默等于让计费/合规口径
  与用户认知分叉）。通道生效后 scanner 侧按其 endpoint/model 调用（透传契约：
  scanner `llm_gateway` 从自身 system_config 读 `llm_endpoint/llm_model`；Spring 侧
  `resolveChannel` 的结果是后续把通道参数写回配置源的输入，见「已知限制」）。
- 审计：`COPILOT_CHANNEL_USED {channelId, model}`（仅非默认通道；无密钥）。
- 前端：工具栏「模型通道」选择器 = 「默认通道」+ `status.model_channels` 中 enabled 的通道。

## 安全注记

- **HITL**：自动确认只发生在服务端、只对安全清单四动作、只一次、审计必带
  `autoConfirmed:true`；权限在 `confirm` 内逐动作重判（`PermissionGuard.allows`），
  权限降级后旧提案不能被自动执行。硬底线六动作在任何模式下都走提案闸门。
- **通道掩码**：apiKey 明文只存在于 `system_config` 与 `resolveChannel` 的内部返回里；
  HTTP 视图、审计、日志、SSE 事件全部只可能出现 `***` 或不出现。
- **deep 委派**：子代理无动作协议（不能写数据）、不能再委派（深度封顶 1）、
  结果摘要 4KB 截断（防上下文膨胀）；委派目标必须是已知角色 id（未知 id 回灌可读错误）。

## deep 模式预算小结

| 维度 | 主代理 | 子代理 |
| --- | --- | --- |
| 工具轮数 | `MAX_TOOL_ROUNDS = 3` | `SUB_AGENT_MAX_TOOL_ROUNDS = 3`（独立计数） |
| 委派能力 | 有 `task`（deep 且白名单） | 无（清单不含 task，深度封顶 1） |
| 写动作 | 角色授权动作可提案 | 无动作协议 |
| 消息条数 | scanner 12 条硬上限（`reserveRoom`） | 同左（独立请求） |
| 结果回灌 | — | ≤4KB 摘要 |
| wall-clock | SSE `timeoutMs`（默认 120s，上限 300s） | 由主轮超时覆盖 |

提示词体积：deep 段约 430 字符（risk 最坏 ≈ 9118 + 430 ≈ 9550，
`CopilotPromptSizeTest` 12000 上限内）。

## 测试输出（实测）

- 后端：`mvn -B -ntp test` → **Tests run: 1038, Failures: 0, Errors: 0, Skipped: 4**
  （基线 993 → 1038，新增 45：迁移 3 + 会话服务 8 + 通道 15 + HITL 7 + 编排三参 13
  − 存量拆并 1；其余全部通过）。环境：`JAVA_HOME=D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2`，
  `TMP=...\spring-api\target\tmp`。
- 前端：**typecheck 0 错误**；**eslint 0 错误**（8 警告全部为存量）；
  **vitest 75 files / 599 tests / 0 failures**（基线 74/583 → +26 新增，
  存量 583 全绿）；**vite build 绿**（TMP=...\web\.cache\tmp；
  注意：esbuild 使用 `TEMP` 而非 `TMP`，本机构建需显式 `$env:TEMP=<web .cache\tmp>`）。
- 新增测试文件：`CopilotOrchestrationMigrationTest`、`AiConfigModelChannelsTest`、
  `CopilotActionServiceHitlTest`、`CopilotServiceToolbarTest`、`CopilotToolbar.test.jsx`；
  扩展：`CopilotConversationServiceTest`、`AiDetection.test.jsx`。

## 已知限制（如实）

- 模型通道的 endpoint/model 覆盖依赖 scanner 的 `llm_gateway` 从 `system_config` 读取；
  `resolveChannel` 已打通校验与解析，**把选中通道的 endpoint/model 写回配置源**的接线
  在 scanner 侧未改动（本次约束不动 `opensca_scanner/`）——当前行为是：请求校验、审计、
  UI 选择器全部就绪，通道切换的实际生效需要后续在配置写回处接线（scanner 侧一行 put）
  或由部署者把主通道维护为全局默认。
- 工作区是会话级绑定与历史过滤，不是工作区实体（无共享/聚合）。
- HITL 安全清单是代码常量（`CopilotActionService.HITL_AUTO_CONFIRM_ACTIONS`），
  管理端可配不在此版本范围。
