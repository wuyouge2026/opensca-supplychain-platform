# 结构化 tool calling —— Spring（Java）侧实施报告

状态：**已完成**（Spring 侧 1–7 项 + 测试；scanner 侧已合并于 `64f041dd`）
日期：2026-12-14
依据：

- `docs/superpowers/specs/2026-12-14-structured-tool-calling-design.md`
- `docs/superpowers/specs/2026-12-14-tool-calling-scanner-report.md`（scanner 侧实测契约）

改动文件：

| 文件 | 性质 |
|------|------|
| `spring-api/src/main/java/com/opensca/api/ai/CopilotToolNames.java` | **新增**（线上名 ↔ 点号名唯一实现） |
| `spring-api/src/main/java/com/opensca/api/ai/CopilotTools.java` | 12 个工具补结构化 `params` + `openAiTools()` |
| `spring-api/src/main/java/com/opensca/api/ai/action/CopilotActionRegistry.java` | 2 个动作补结构化 `params` + `openAiTools()` |
| `spring-api/src/main/java/com/opensca/api/ai/CopilotService.java` | 对话循环接入 `tools` / `toolCalls`，提示词改教函数调用，条数与长度上限 |
| `spring-api/src/test/java/com/opensca/api/ai/CopilotToolNamesTest.java` | **新增**（5 例） |
| `spring-api/src/test/java/com/opensca/api/ai/CopilotToolCallingTest.java` | **新增**（9 例，对话循环契约） |
| `spring-api/src/test/java/com/opensca/api/ai/CopilotPromptSizeTest.java` | **新增**（1 例，提示词长度守卫） |
| `spring-api/src/test/java/com/opensca/api/ai/CopilotToolsTest.java` | +4 例（schema / args 一致性 / 必填一致性 / 形状 / 过滤） |
| `spring-api/src/test/java/com/opensca/api/ai/action/CopilotActionRegistryTest.java` | +2 例（动作 schema 形状、与 argsSchema 一致） |

未触碰：`web/`、`opensca_scanner/`、`MAX_MESSAGES`（仍 12）、`MAX_MESSAGE_CHARS`（仍 20000）、
出口白名单、动作提案/确认/审计链路、`CopilotService` 的构造器个数（仍是**单个**）。

## 1. 逐项改动

| # | 要求 | 实现 |
|---|------|------|
| 1 | `CopilotToolNames`：`toWire` / `fromWire`，唯一实现，注释说明 OpenAI 字符集 | 新增 final 工具类：`toWire`（`.`→`_`）、`fromWire`（`_`→`.`），另加 `isWireName`（`^[a-zA-Z0-9_-]{1,64}$`，与 scanner 的 `_TOOL_NAME_PATTERN` 同一条）与 `isResolvable`（再多容忍点号，挡住「网关原样回传点号名」这种兼容实现）。类注释写明：OpenAI function name 不允许点号，而本平台的工具名/动作 id 都是点号形式；两端各写一份必然分叉。**不变式：内部名不得含下划线**，否则映射不是单射——由测试遍历全部工具名/动作 id 钉住 |
| 2 | `CopilotTools`：12 个工具补 `params`（properties + required），保留 `args` 文本，新增 `openAiTools()` | 每个 `DEFINITIONS` 条目多一个 `params` 键（JSON Schema object 片段），`args` 文本逐字保留。`openAiTools()` / `openAiTools(Predicate)` 生成 `[{type:function, function:{name(线上名), description, parameters}}]`；过滤谓词与提示词清单共用（`CopilotAgents.allows`）。**新增断言：`params.properties` 的参数名集合 == `args` 文本里提到的参数名集合**，外加 `required` == 文本里标「必填」的那几个 |
| 3 | `CopilotActionRegistry`：两个动作同样给结构化 schema | `ActionDef` 增加第 7 个分量 `params`（`Map<String,Object>`）；`finding.review` 的 `params` 与既有 `FINDING_REVIEW_ARGS_SCHEMA` 同义（含 `status` 的 enum），`finding.retest` 的 `params` 与其人读 `argsSchema` 同义。新增 `openAiTools()` / `openAiTools(Predicate)`，描述里显式写「用户确认后才执行、调用后本轮结束」。测试比对 `params` 与 `argsSchema` 的参数名/必填集合 |
| 4 | `CopilotService`：每轮带 `tools`；读 `toolCalls`；`fromWire` 后**与文本路径同一套分派**；标准形态回灌 | 每条调用：`fromWire(name)` → `actionsEnabled ? CopilotActionRegistry.find(name) : null`；命中且 `belongsToAgent` → `actionService.propose`（**终态**，break）；命中但角色无权 → `ACTION_UNSUPPORTED_ANSWER` + `actionRefused=agent-not-permitted` 留痕（终态）；否则 `CopilotAgents.allows` 通过才 `tools.execute`，不通过 → 可读拒绝（不执行）。回灌：`assistant{content, tool_calls:[{id,type:function,function:{name(线上名),arguments(JSON 字符串)}}]}` + 每条调用一条 `role:"tool"{tool_call_id, content:JSON}`。动作是终态，不回灌 |
| 5 | 尊重 scanner 上限：条数留余量、结果截断且截断可见 | 见 §2.2 / §2.3 |
| 6 | 保留文本协议兜底 | `toolCalls` 为空时沿用原有 `parseActionCall` → `parseToolCall`（JSON → XML → 混合）逐字节不变；兜底回灌仍是「assistant 原文 + user 工具结果」形态（scanner 的角色白名单接受）。`tools` 仍每轮都带 |
| 7 | 有 `tools` 时不再教手写 JSON/XML，只留一句兜底；测长度 | `toolProtocol/actionProtocol` 增加 `structured` 分支：主指令改成「**直接使用函数调用（function calling）**」，末尾保留**一句**兜底（`只输出一个 JSON` / `只输出一个动作 JSON` + `不要用 <tool_call> 等 XML 标签包裹`）。长度实测见 §4 |

## 2. scanner 四条硬约束的落实

### 2.1 线上名必须映射回来

- 发出去：`toWire`（`findings.stats` → `findings_stats`）。`tools[].function.name` 与回灌的
  `assistant.tool_calls[].function.name` 都用线上名。
- 收回：`fromWire` 之后才查动作注册表 / `CopilotAgents` 白名单。
- 名字不合规范时**不执行任何东西**：`isResolvable` 失败 → 回灌「工具名不合法」；能解析但不在
  白名单 → 回灌「当前智能体不支持该工具」；两者都不调用 `tools.execute`。
- 用例：`CopilotToolCallingTest.未知线上名被拒绝且不执行任何工具`（`verify(tools, never())`）。

### 2.2 每轮都必须带 `tools`

`postChat(...)` 是唯一的出口：`tools` 非空时恒带 `tools` + `tool_choice:"auto"`，而
`openAiTools` 在进入循环**之前**算一次，整个循环复用同一个列表——不存在「某一轮忘了带」的
分支。`role:"tool"` 消息只在这个前提下产生（构造上不可能出现无 `tools` 的 tool 消息）。
用例：`结构化工具调用被执行并按标准形态回灌`、`多轮工具调用按tool_call_id配对` 均断言
`requests` 里**每个**请求体都有 `tools`。

### 2.3 `MAX_MESSAGES = 12`（每轮 +2）

- 常量：`SCANNER_MAX_MESSAGES = 12`、`MESSAGE_HEADROOM = 2` → `MAX_REQUEST_MESSAGES = 10`。
- 组装：`system + 服务端历史 + 本轮问题 + 本轮轮次消息`。
- **发请求前**：`reserveRoom(history, 2 + turns.size(), 0)`；**追加回灌前**：
  `reserveRoom(history, 2 + turns.size(), 1 + calls.size())`（结构化）或 `..., 2`（文本兜底）。
- `reserveRoom` 的空间来源**只有服务端历史**：不够就先丢最老的，绝不为腾地方去砍本轮已产生的
  消息；连历史都丢光还放不下 → 返回 false，调用方**不执行工具**、直接以
  `CAP_REACHED_ANSWER` 收尾（不给用户空气泡）。
- 用例：`消息条数始终不越scanner上限且循环会收敛`（历史满 8 条 + 每轮 3 个调用）：断言所有
  请求 `messages.size() <= 10`，且循环确实收敛、answer 非空。

### 2.4 `MAX_MESSAGE_CHARS = 20000`（工具结果也算）

- `MAX_TOOL_CONTENT_CHARS = 8000`：`toolResultContent` 序列化结果超过 8000 字符时，**整段替换**
  为一个合法 JSON 对象 `{ok, tool, truncated:true, note, originalChars}`，而不是切一半的 JSON。
  模型能从 `truncated:true` + `note` 知道「数据被截断，要缩小范围」，且解析器永远拿到合法 JSON。
- 文本兜底路径也走同一个 `toolResultContent`（原来直接 `json.write(toolResult)`，没有上限）。
- 用例：`超大工具结果被截断且仍是合法JSON`（30k 结果 → content < 20000、`truncated==true`、
  `json.readMap` 解析成功）；`消息条数始终不越scanner上限且循环会收敛` 另断言所有消息
  `content.length() < 20000`。
- `tools` 定义自身另有 `MAX_TOOLS_CHARS = 20000`：`结构化工具调用...` 用例断言
  `json.write(tools).length() < 20000`（实测 12 工具 + 2 动作远低于此）。

## 3. 请求/响应形态（实际发出的样子）

```json
{"messages":[
   {"role":"system","content":"…（含提示词）"},
   {"role":"user","content":"当前页面：…\n我的问题：55 号项目有几条高危？"},
   {"role":"assistant","content":"","tool_calls":[
     {"id":"call_1","type":"function",
      "function":{"name":"findings_stats","arguments":"{\"projectId\": 55}"}}]},
   {"role":"tool","tool_call_id":"call_1","content":"{\"ok\":true,\"tool\":\"findings.stats\",…}"}],
 "tools":[{"type":"function","function":{"name":"findings_stats","description":"…",
           "parameters":{"type":"object","properties":{…},"required":["projectId"]}}}],
 "tool_choice":"auto"}
```

分派例子（同一轮里既有工具又有动作时）：工具先执行并回灌；一旦遇到注册表命中的动作，
立即转成提案并**终止循环**（动作是终态，与文本协议一致）。

## 4. 测试

### 4.1 新增/变更的用例

- `CopilotToolNamesTest`（5）：双向映射、null/空白安全、**全部**工具名与动作 id 往返一致且线上名
  合法且不含下划线、非法线上名识别、点号名容错。
- `CopilotToolsTest`（+4）：**参数名集合 == args 文本参数名集合**（防两处真相漂移）、
  `required` == 文本「必填」集合、`openAiTools()` 形状（type/function/name/description/parameters、
  线上名合法且不重复、收回名字仍在白名单）、按谓词过滤。
- `CopilotActionRegistryTest`（+2）：`openAiTools()` 形状（含「确认」字样）、`params` 与
  `argsSchema` 参数名/必填一致。
- `CopilotToolCallingTest`（9）：
  1. toolCalls → 工具执行 + 标准形态回灌（含 `tools` 每轮、`tool_choice`、`arguments` 原样回灌）；
  2. toolCalls → 动作提案（终态、单次请求、`tools` 里有动作）；
  3. 多轮（tool → tool → answer）`tool_call_id` 严格配对；
  4. 条数与单条长度上限（历史满 8 + 每轮 3 调用）；
  5. 超大结果截断（合法 JSON + `truncated`）；
  6. `toolCalls` 为空 → 回退文本解析；
  7. 未知线上名不执行任何工具；
  8. 关闭动作开关时不提案/不执行/不下发动作；
  9. 提示词主指令改教函数调用（`doesNotContain("**只输出一个 JSON**")` + 仍保留一句兜底）。
- `CopilotPromptSizeTest`（1）：实测长度并断言 < 20000（同时守住「不该增长太多」）。

### 4.2 命令与输出

```powershell
$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'; $env:TEMP=$env:TMP
mvn -B -ntp test          # 工作目录 spring-api
```

```
[WARNING] Tests run: 514, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS
```

基线（改动前同一命令）：`Tests run: 493, Failures: 0, Errors: 0, Skipped: 4` →
**0 failures 保持，+21 个新用例**（5+9+1+4+2）。既有 493 个用例**一个都没改**（含
`CopilotServiceXmlProtocolTest` 里三条提示词断言）。

## 5. 提示词长度实测（`remediation`，最坏情况：工具 + 动作两段都在）

| 时点 | 长度 | 说明 |
|------|------|------|
| 任务书给出的历史值 | 8523 | 早于 `0be59a6a`（该提交给动作协议加了「消歧」段落，约 129 字符） |
| 本次改动前的 HEAD（实测） | **8652** | 8523 + 129 ≈ 8652，与上面的推断吻合（`CopilotPromptSizeTest` 在未改代码时跑出该值） |
| 本次改动后 | **8728** | +76（+0.9%） |

`8728 / 20000 = 43.6%`，距 scanner 单条上限仍有 **11272** 字符余量。

**为什么不是变短**：设计文档预计「少一大段」，但实测旧提示词里教手写 JSON 的只有约 200 字符
（两行），而新指令要同时说清「用函数调用」+「一句兜底」，净增 76 字符。这是保留兜底（要求 6）
的必然代价：兜底文案里的 `只输出一个 JSON` / `不要用 <tool_call>` 正好也是既有三条提示词断言的
锚点，所以**既有测试无需修改**。若要进一步压缩，只能删掉兜底或删掉 `args` 文本，两者都不划算。

## 6. 设计取舍

1. **动作与只读工具同处一个 `tools` 数组。** 模型只发一次 `tool_calls`，Spring 侧按名字分派；
   若分成两个列表，就得在提示词里再教一次「这是动作、那是工具」，等于把结构化调用又降级成文本
   约定。安全边界没变：命中注册表也只是**提案**，真正执行仍要用户确认（`CopilotActionService`）。
2. **`fromWire` 在分派之前、且只做一次。** 先用 `fromWire` 得到点号名，再去查注册表与白名单；
   反过来（拿线上名直接查）会永远匹配不上，是 scanner 报告 §5.1 点名的坑。
3. **裁剪只动服务端历史。** 历史是「背景」，本轮轮次是「这一问的推进」；丢背景最多答偏，丢轮次
   会让模型看到无结果的 `tool_calls`（上游大概率 400→502）。
4. **截断用标记对象而不是省略号。** `truncated:true` + `note` + `originalChars` 让模型知道「数据
   不全、要缩小范围」，而 `preview` 式截断既可能切坏代理对，也解决不了「模型把半份数据当全量」。
5. **数字统一还原成 `Long`。** 复用 XML 路径的 `normalizeNumbers`：执行侧对 `findingIds` 的自检
   只认 JSON 数字，`Integer`/字符串会 fail-closed。
6. **非法名与未授权名分开报错。** 前者要模型改格式，后者要模型改用别的工具；混成一句会让模型
   换着名字瞎试。

## 7. 关注点 / 风险

1. **未对真实网关做端到端验证。** 本机没有可用的 LLM 凭据，所有断言都是对着 scanner 报告的
   契约（请求/响应形状）在单测里钉的；设计文档验收项「同一句提问连续 5 次产出提案 5/5」仍需
   在联调环境跑。
2. **回灌的 `arguments` 原样透传，没有长度上限。** 它来自模型自身输出（通常很短），但若上游给出
   超大 `arguments`，`assistant` 消息会撞上 20000 上限。按契约它不该出现，故未加拦截（要在回灌
   前砍 `arguments` 就只能破坏 JSON，代价更大）。
3. **长期对话会丢早期上下文。** 为了不撞 12 条上限，历史会被裁掉最老的几条；被裁的内容不会
   再进模型上下文（会话落库不受影响）。
4. **同一轮里「工具 → 动作」组合**：工具已执行并写进调用轨迹，但动作是终态，那些结果不会回灌给
   模型（这一轮就结束了）。属于可接受的浪费，且不会造成「未确认就改数据」。
5. **开关关闭时两条路径的留痕不同**：文本协议下动作 JSON 会被当作普通回答原样返回（既有断言），
   结构化路径下同名调用会被当作「未授权工具」回灌一条可读拒绝，并不产生 `actionRefused`
   审计字段（该字段只在「注册表命中但角色无权」时出现）。行为都安全，但审计口径有差异，后续若
   要统一，建议在结构化路径上也识别「动作命名空间」并记 `unknown-action`。
6. **`MAX_TOOL_ROUNDS = 3` 未改。** 每轮多调用（如 3 个）时，10 条消息预算只够两轮回灌，第三轮会
   以 `CAP_REACHED_ANSWER` 收尾——用户看到的是「请把问题拆小」，不是错误。
7. **`MAX_REQUEST_MESSAGES = 10` 是 Java 侧的假设。** 若哪天 scanner 放宽/收紧 `MAX_MESSAGES`，
   这里必须同步（常量注释已标注来源）。
8. 前端契约未变：响应仍是 `answer/model/contextSummary/toolCalls/conversationId[/proposedAction]`，
   `toolCalls` 轨迹形状不变（`{tool,args,ok,rows?,error?}`）。
