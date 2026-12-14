# 结构化 tool calling —— scanner（Python）侧实施报告

状态：**已完成**（scanner 侧 1–6 项 + 测试；Spring 侧由并行任务负责）
日期：2026-12-14
依据：`docs/superpowers/specs/2026-12-14-structured-tool-calling-design.md`
改动文件：

- `opensca_scanner/opensca_scanner/service/llm_gateway.py`
- `opensca_scanner/opensca_scanner/service/routers/internal_copilot.py`
- `opensca_scanner/tests/test_copilot_tool_calling.py`（新增，27 个用例）

未触碰：`spring-api/`、`web/`、`MAX_MESSAGE_CHARS`（仍为 20000）、`MAX_MESSAGES`（仍为 12）、
出口白名单（`core/llm_egress.py` 完全未改）、任何落盘/落库路径。

## 1. 逐项改动

| # | 要求 | 实现 |
|---|------|------|
| 1 | `/chat` 接受可选 `tools` / `tool_choice` 并透传；缺省时逐字节不变 | `copilot_chat` 先 `validate_tools(payload.get("tools"))`，再 `validate_messages(..., structured_tools=tools is not None)`，最后 `call_chat_completion(..., tools=tools, tool_choice=tool_choice)`。`tools` 缺省时三个新形参分别是 `None`/`False`/`None`，请求体与旧代码一致 |
| 2 | 请求体只在实际提供时加 `tools` / `tool_choice` | `call_chat_completion` 里 `if tools: body["tools"] = tools; if tool_choice is not None: body["tool_choice"] = tool_choice` |
| 3 | 解析 `choices[0].message.tool_calls` → `toolCalls:[{id,name,arguments}]`，`arguments` 保持 JSON 字符串 | 新增公共函数 `parse_tool_calls()`；`arguments` 是字符串时**原样保留**（含空格/键序），非字符串（少数兼容实现给对象）才 `json.dumps` 回字符串，保证对 Java 的契约恒定为字符串 |
| 4 | 修消息清洗：放行 `tool_calls` / `tool_call_id` / `name`，保留长度与空内容校验 | `validate_messages(..., structured_tools: bool = False)`：开启时角色白名单加 `tool`，按 `_TOOL_EXTRA_FIELDS`（`assistant: tool_calls,name` / `tool: tool_call_id,name`）**重建**字段；空内容仅在 `assistant` 带 `tool_calls` 时保留，其余照旧跳过；长度上限对 `content + 工具字段` 合计生效 |
| 5 | 空回答 + 非空 `toolCalls` 不 502 | `if not str(answer).strip() and not tool_calls: raise 502` |
| 6 | `toolCalls` 缺省 `[]` | 返回值恒含 `"toolCalls": tool_calls`（`parse_tool_calls` 无内容时返回 `[]`） |

新增的防御性常量/规则（都在 `llm_gateway`，不影响既有链路）：

- `MAX_TOOLS = 64`：单次工具条数上限。
- `MAX_TOOLS_CHARS = 20000`：工具定义序列化后的字符上限（与单条消息同量级）。
- `_TOOL_NAME_PATTERN = ^[a-zA-Z0-9_-]{1,64}$`：不符合 OpenAI function name 规范（例如忘了把
  `findings.stats` 的点换成下划线）时返回**可读 400**，而不是让上游 400 变成含糊的 502。
- `tool_choice` 只接受 `auto` / `none` / `required`，或 `{"type":"function","function":{"name":…}}`；
  **只带 `tool_choice`、没有 `tools` 时忽略并不发送**（孤立的 `tool_choice` 会让上游 400），
  同时 `logger.warning` 留痕，便于发现调用方接线错误。
- `tools: []` 与不传等价（调用方开关关闭时多传空数组不应该让整轮 400）。

## 2. 精确的请求 / 响应 diff

### 2.1 不传 `tools`（文本协议 / 回归路径）

请求体**逐字节不变**：

```json
{"model": "Qwen4-35B-A3B",
 "messages": [{"role": "user", "content": "你好"}],
 "temperature": 0.2,
 "stream": false}
```

响应体只多一个字段（`toolCalls` 缺省 `[]`，见要求 6）：

```diff
- {"answer": "…", "model": "…", "usage": {…}}
+ {"answer": "…", "model": "…", "usage": {…}, "toolCalls": []}
```

### 2.2 传 `tools` + `tool_choice`

```diff
 {"model": "Qwen4-35B-A3B",
  "messages": [
    {"role": "system", "content": "…"},
    {"role": "user", "content": "55 号项目有几条高危？"},
    {"role": "assistant", "content": "", "tool_calls": [
      {"id": "call_1", "type": "function",
       "function": {"name": "findings_stats", "arguments": "{\"projectId\":55}"}}]},
    {"role": "tool", "tool_call_id": "call_1", "content": "{\"items\":[…]}"}],
  "temperature": 0.2,
- "stream": false}
+ "stream": false,
+ "tools": [{"type": "function", "function": {"name": "findings_stats", "description": "…",
+            "parameters": {"type": "object", "properties": {…}}}}],
+ "tool_choice": "auto"}
```

上游（实测形态，`content` 空串、`arguments` 是 JSON **字符串**）：

```json
{"choices": [{"message": {"content": "",
  "tool_calls": [{"id": "call_5b0e…", "type": "function",
    "function": {"name": "findings_stats", "arguments": "{\"projectId\": 55, \"severity\": \"high\"}"}}]}}]}
```

scanner 返回（`arguments` 一个字符都没动）：

```json
{"answer": "",
 "model": "Qwen4-35B-A3B",
 "usage": {…},
 "toolCalls": [{"id": "call_5b0e…", "name": "findings_stats",
                "arguments": "{\"projectId\": 55, \"severity\": \"high\"}"}]}
```

`/internal/ai/remediation`（修复建议）对外响应不变：它只取 `draft/model/prompt_version`，
`call_chat_completion` 多返回的 `toolCalls` 不外泄；`build_messages` 也不传 `structured_tools`，
清洗行为与改造前完全一致。

### 2.3 错误语义

| 场景 | 改造前 | 改造后 |
|------|--------|--------|
| `content` 空、无 `tool_calls` | 502 `大模型返回了空回答` | 不变 |
| `content` 空、有 `tool_calls` | （会 502 —— 工具循环每一轮都挂） | **200**，正常返回 `toolCalls` |
| `content` 全空白、有 `tool_calls` | 502 | 200（同上，`strip()` 判定） |
| 上游 `tool_calls` 里有畸形条目 | 不适用 | 逐条丢弃 + `logger.warning`，其余正常返回 |
| 请求非法：`role:"tool"` 但未带 `tools` | 400 `不支持的消息角色` | 不变（回归闸） |
| 请求非法：`role:"tool"` 缺 `tool_call_id` | 400（同上） | 400 `（role=tool）缺少 tool_call_id` |
| 请求非法：工具名带点 / 非 `function` / 超量 / 超大 | 不适用（直接转发） | 400，带第几个工具与原因 |

## 3. 测试

新文件 `opensca_scanner/tests/test_copilot_tool_calling.py`（pytest + monkeypatch `httpx.Client`，
与 `test_llm_egress.py` / `test_scanner_artifacts.py` 同风格：假客户端捕获真正发往网关的请求体）：

- 请求体：不传 `tools` 时请求体与响应体逐字段断言；`tools`/`tool_choice` 透传；
  未给 `tool_choice` 时请求体无该字段；`tools: []` 等同未提供（且不放宽角色白名单）；
  孤立的 `tool_choice` 被忽略；工具名带点 → 400 且**不发请求**；超大工具定义 → 400。
- 响应：`tool_calls` → `toolCalls` 形状（`id`/`name`/`arguments`，`arguments` 断言 `isinstance(str)`）；
  多调用保序；无调用时 `toolCalls == []`；畸形条目被丢弃不影响整轮。
- 空回答：空 `content` + 有调用 → 200；纯空白 `content` + 有调用 → 200；
  空 / 纯空白 `content` 且无调用 → 502 且含"空回答"。
- 清洗：标准四轮回灌（system/user/assistant.tool_calls/tool）字段完整保留；
  不传 `tools` 时 `role:"tool"` 仍 400、`assistant.tool_calls` 与未知字段仍被剥掉；
  角色不需要的附加字段被丢弃；`role:"tool"` 缺 `tool_call_id` → 400；
  `content` 超 `MAX_MESSAGE_CHARS` → 400 且不发请求；**工具参数字符串不能绕过长度上限**；
  全空消息仍 400；条数上限仍 400。
- 边界未被放宽：带 `tools` 时出口白名单仍拦（503）、未启用 LLM 仍 503（503）、
  响应体只有 `answer/model/usage/toolCalls` 四个键，网关不"执行"也不伪造工具结果。

### 3.1 命令与输出（最终代码，本机）

```powershell
# 仓库根目录
.\.venv\Scripts\python.exe -m pytest opensca_scanner/tests/test_copilot_tool_calling.py -q
```

```
collected 27 items
opensca_scanner\tests\test_copilot_tool_calling.py ..................... [ 77%]
......                                                                   [100%]
======================== 27 passed, 1 warning in 1.22s ========================
```

相邻契约用例（含"改造后 Copilot 仍 fail-closed / 角色白名单仍生效"那条既有回归）：

```powershell
.\.venv\Scripts\python.exe -m pytest opensca_scanner/tests/test_remediation_contract.py `
    opensca_scanner/tests/test_llm_egress.py opensca_scanner/tests/test_router_mounting.py -q
```

```
======================= 34 passed, 3 warnings in 7.53s ========================
```

全量套件（README 给出的跑法）：

```powershell
.\.venv\Scripts\python.exe -m pytest opensca_scanner/tests/ -q
```

```
====== 8 failed, 1929 passed, 6 skipped, 5 warnings in 255.93s (0:04:15) ======
```

**这 8 个失败全部是改造前就存在的环境性失败**，已用"暂存改动 → 在 HEAD 上重跑"证明：

```
# git stash push 掉两个源文件后，用同样的命令单跑这 4 个文件
====== 8 failed, 44 passed, 3 skipped in 20.12s ======
test_logging_setup.py::test_entry_configures_logging_so_module_info_is_visible[fastapi_app]
test_logging_setup.py::test_logging_setup_is_idempotent
test_scan_guard.py::TestPathGuard::{test_input_outside_root_Rejected,
  test_tool_outside_root_Rejected, test_tool_traversal_Rejected}
test_upgrade_flow.py::TestUpgradeFlow::{test_full_flow_local_bare_repo, test_dry_run_push_false_no_pr}
test_upload_input_guards.py::test_fake_7z_bad_file_rejected
```

- `test_upload_input_guards::test_fake_7z_bad_file_rejected`：`ModuleNotFoundError: No module named 'py7zr'`（本机未装可选依赖）。
- `test_upgrade_flow`（2 个）：临时裸仓里 `git push` exit 128（本机 git 环境）。
- `test_scan_guard`（3 个）+ `test_logging_setup`（2 个）：本机 Windows 路径/日志子进程环境，与本次改动无关（改动文件不含这些模块）。

其他：`ruff check` 全绿（`--no-cache`，因为 `.ruff_cache` 在本机被 ACL 挡住）。
`ruff format --check` 对两个源文件仍报差异，**但差异只落在改造前就存在的三处**
（`LlmEgressError` 的 `raise`、网络异常 `raise`、上游 HTTP 400 的 `raise`）；
新增代码已按 ruff formatter 的口径排版，未顺手改动无关行。

## 4. 设计取舍（为什么这样写）

1. **`structured_tools` 由"请求里有没有 `tools`"决定，而不是无条件放开。**
   设计文档的验收要求"`tools` 不传时行为与改造前一致"，而改造前 `role:"tool"` 会被 400
   （`test_remediation_contract.py` 已把这条锁成回归闸）。无条件放开会让这条既有守卫失效，
   也会让"没启用工具却带 tool 消息"的请求变成发往上游的半合法请求。
2. **清洗是"按角色白名单重建"而不是"多保留几个键"。**
   否则调用方塞进 `tool_calls[].function` 的任意 JSON 会被原样转发到上游；
   现在 `_normalize_inbound_tool_calls` 只重建 `id`/`type`/`function.name`/`function.arguments`。
3. **入站严格、出站宽松。**
   入站（Java→scanner）结构错就 400 并指明第几条：它与 `role:"tool"` 的 `id` 必须对齐，
   悄悄丢弃只会让上游报更含糊的错。出站（网关→scanner）畸形 `tool_calls` 逐条丢弃，
   因为一条坏条目不该毁掉整轮（表现为"无法解析"），但也不能伪造。
4. **`arguments` 只在非字符串时才 `dumps`。** 字符串一律原样透传（含空格与键序），
   满足"原样返回 JSON 字符串"的契约；同时保证 Spring 侧可以无条件把它交给 JSON 解析器。
5. **工具字段也计入单条字符上限。** 否则把几 MB 文本塞进
   `tool_calls[].function.arguments` 就能绕过 `MAX_MESSAGE_CHARS`，白拿一次外发额度。

## 5. 关注点 / 风险

### 5.1 名字映射：scanner 返回的是**线上名**（`findings_stats`），不是点号名

设计文档 `§名字映射` 明确 `CopilotToolNames.toWire/fromWire` 只在 Spring 侧实现，scanner 侧
实施要点（1–4）也没要求映射，因此 **scanner 原样返回网关给的名字**（`findings_stats`）。
但同一份文档的响应示例写的是 `"name": "findings.stats"`。两者不一致，
**Spring 侧必须对 `toolCalls[].name` 做 `fromWire`** 才能命中 `findings.stats` 的白名单 /
动作注册表；如果 Spring 直接拿 `name` 当点号名用，会发现"工具有定义却匹配不上"。
建议 Spring 侧补一条断言把这件事钉住。

### 5.2 消息清洗放开之后的实际安全影响（逐条评估）

- **新增可透传的字段只有 3 个，且按角色限定**（`assistant.tool_calls/name`、
  `tool.tool_call_id/name`），未知字段依旧被丢弃；`system/user` 一个附加字段都不接受。
- **没有新增执行面**：网关仍然只是把消息转发给模型，不解析参数、不查库、不调工具；
  "不落盘、不落库正文"没有任何新分支（本文件不写文件、不连数据库）。
- **没有新增提权**：能构造 `role:"tool"` 消息的主体本来就是持有服务间凭据的 Java 侧，
  它此前已经可以注入任意 `system` 内容。`role:"tool"` 只是让同一段文本换个角色标注，
  对模型的"可信度"影响等价于把结果写进 `system`——所以没有把不可信用户输入变成可信的路径。
- **出口门禁未动**：`assert_egress_allowed` 调用点、白名单语义、503 语义均未改，
  且新增用例 `test_工具调用不放宽出口门禁` 专门守住"带 tools 也照样拦"。
- 唯一**行为放宽**：`role:"tool"` 与空 `content` 的 assistant 消息不再被 400/丢弃。
  前者是标准回灌必需；后者只在带 `tool_calls` 时生效（否则仍按空消息跳过）。

### 5.3 需要 Spring 侧配合的三个硬约束

1. **每一轮都必须带 `tools`**：`role:"tool"` 消息的合法性由"本轮是否带 `tools`"决定。
   若某一轮回灌时漏传 `tools`，scanner 会 400 `不支持的消息角色: tool`（这是刻意的
   "不传即旧行为"）。建议 Spring 在整个工具循环里恒定带 `tools`。
2. **每条 `role:"tool"` 必须带 `tool_call_id`**，且与上一轮 assistant 的 `tool_calls[].id` 一致；
   缺失直接 400，不会去猜。
3. **`MAX_MESSAGES = 12` 与工具循环相冲突（既有风险，本次未改）**：
   system + user + 每轮（assistant + tool）共 2 条，`MAX_TOOL_ROUNDS` 一循环就顶到 12 条上限。
   现在文本协议下也要回灌，但结构化循环更容易触发。Spring 侧需要在发请求前裁剪历史
   （只留最近几轮）或两侧一起评估把上限提上去——**本次按要求未改 `MAX_MESSAGES`**。

### 5.4 其他

- **大工具结果会被长度上限挡住**：工具结果正文计入 `MAX_MESSAGE_CHARS = 20000`。
  回灌 `findings` 列表这类大 JSON 时若超过 20k，整轮 400。Spring 侧应在回灌前裁剪/摘要，
  并把"结果被截断"如实告诉模型（而不是让 scanner 放宽闸门）。
- **空 `content` 的 `role:"tool"` 会被跳过**：保持"空内容跳过"的既有语义，
  于是上一轮的 assistant `tool_calls` 会缺结果，上游大概率 400→502。
  这是调用方数据问题，不是安全口子；如需更早暴露，可后续把"tool 消息空内容"也改成 400。
- 本机 `.pytest_cache` / `.ruff_cache` 写入被 ACL 拒绝（`PytestCacheWarning`），
  与代码无关；用 `-p no:cacheprovider` / `--no-cache` 可消噪。
