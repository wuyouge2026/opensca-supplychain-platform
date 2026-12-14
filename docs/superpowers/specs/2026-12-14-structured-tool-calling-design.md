# Copilot 改用结构化 tool calling（替代文本协议）

状态：**已验证网关支持，进入实施**
日期：2026-12-14

## 为什么改

实测 Qwen4-35B-A3B 在「教它在文本里写 JSON」这条路上不稳定：同一会话里 JSON、纯 XML、
XML 外壳塞 JSON、`<function=NAME>{"json"}` 等变体混着出，约 1/5 成功率。已加的两层容错只是
治标，继续堆变体解析会不断削弱「回答里夹 JSON 不能被误判」这条安全规则。

实测网关（`https://aip.b.qianxin-inc.cn/v1`）**支持 OpenAI 兼容的结构化 tool calling**：

```
请求带 tools=[{type:function, function:{name,description,parameters}}]
响应 choices[0].message = {content:"", tool_calls:[{id:"call_5b0e…",
  function:{name:"findings_stats", arguments:"{\"projectId\":55,\"severity\":\"high\"}"}}]}
```

`arguments` 是 **JSON 字符串**（与 OpenAI 一致），`content` 为空串。

## 服务间契约（Spring ↔ scanner）

**请求** `POST /api/internal/copilot/chat`

```json
{
  "messages": [
    {"role": "system", "content": "…"},
    {"role": "user", "content": "…"},
    {"role": "assistant", "content": "", "tool_calls": [{"id": "call_1", "type": "function",
      "function": {"name": "findings_stats", "arguments": "{\"projectId\":55}"}}]},
    {"role": "tool", "tool_call_id": "call_1", "content": "{\"items\":[…]" }
  ],
  "tools": [{"type": "function", "function": {"name": "…", "description": "…", "parameters": {…JSON Schema…}}}],
  "tool_choice": "auto"
}
```

`tools` / `tool_choice` 可选：不传时行为与现在**逐字节一致**（文本协议仍可用）。

**响应**

```json
{
  "answer": "…",
  "model": "…",
  "usage": {…},
  "toolCalls": [{"id": "call_5b0e…", "name": "findings.stats", "arguments": "{\"projectId\":55}"}]
}
```

- `answer` 可能为空串（纯工具调用轮次）——**此时不能判成"空回答"错误**
- `toolCalls` 缺省为空数组
- `arguments` 原样返回 JSON **字符串**，由 Spring 解析

## 名字映射（必须做）

OpenAI 的 function name 规范是 `[a-zA-Z0-9_-]{1,64}`，现有工具名与动作 id 都带点
（`findings.stats`、`finding.review`）。所以：

- **发给模型**：点替换成下划线（`findings_stats`、`finding_review`）
- **收回时**：还原成点号，再走原有的工具白名单 / 动作注册表

新增 `CopilotToolNames`（Spring 侧）：`toWire(name)` / `fromWire(name)`，两端唯一实现。

## 实施要点

### scanner 侧
1. `/chat` 接受可选 `tools` / `tool_choice`，透传给 `llm_gateway`
2. `llm_gateway` 请求体加 `tools` / `tool_choice`；解析 `choices[0].message.tool_calls`
3. **消息清洗放开**：现在只保留 `{role, content}`，会把 `tool_calls` / `tool_call_id` / `name`
   全剥掉，导致标准回灌失效。需允许这几个字段透传（仍做长度与空内容校验）
4. `answer` 为空但 `toolCalls` 非空 → 正常返回，不报 502

### Spring 侧
5. `CopilotTools`：为每个工具补 `params`（JSON Schema fragment），新增 `openAiTools()`；
   保留现有 `args` 文本给提示词用，**并用测试断言两者参数名集合一致**（避免两处真相漂移）
6. `CopilotActionRegistry`：动作同样生成 schema（复用现有 `argsSchema` 的语义，改成结构化）
7. `CopilotService`：请求带 `tools`；按 `toolCalls` 分派——
   **名字还原后命中注册表 → 动作提案；否则 → 工具执行**（与文本协议的分派规则完全一致）
8. 工具结果按标准形态回灌（`assistant.tool_calls` + `role:"tool", tool_call_id`），
   循环到没有 `toolCalls` 为止（沿用现有 `MAX_TOOL_ROUNDS`）
9. **保留文本协议走 fallback**：`toolCalls` 为空时仍尝试原有 JSON/XML 解析，
   网关或模型不支持 tools 时不至于整体失效
10. 提示词：有 `tools` 时不再教模型手写 JSON/XML（少一大段），只在 fallback 说明里提一句

## 验收

- [ ] 同一句提问连续 5 次，产出提案 **5/5**（文本协议时代约 1/5）
- [ ] 工具链（先 `projects.search` 再 `findings.stats`）能连续调用并回灌
- [ ] 动作提案 → 确认 → 数据变更 → 409 → 会话留痕 → 审计，端到端通过
- [ ] `tools` 不传时行为与改造前一致（既有 493 个用例全绿）
- [ ] 反误判：正常回答里夹 JSON/XML 示例仍不被当调用
