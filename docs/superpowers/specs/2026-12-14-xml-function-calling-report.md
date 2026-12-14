# XML 函数调用兼容 —— 修复报告（2026-12-14）

## 1. 背景与线上症状

开启 Copilot 写动作后默认可用（`c558d6f6`）后暴露的阻塞缺陷：部署的 Qwen4 **同一会话内会混用两种调用格式**。

- 第 1 轮：`{"tool":"projects.search","args":{"keyword":"G14-Probe-Misconfig"}}` → 正常解析，`toolCalls` 一条；
- 第 2 轮：

```xml
<tool_call>
<function=findings.stats>
<parameter=projectId>
55
</parameter>
<parameter=severity>
high
</parameter>
</function>
</tool_call>
```

→ `toolCalls` 为空、`proposedAction` 缺失，**原始 XML 被当成回答文本返回，并写入会话历史**。

根因：`CopilotService` 只认「整段就是一个 JSON 且含 `tool` / `action` 键」的载荷（该严格性用于防止回答里的 JSON 示例被误判为调用），XML 形态完全落在协议之外。

## 2. 改动清单

| 文件 | 改动 |
| --- | --- |
| `spring-api/src/main/java/com/opensca/api/ai/CopilotService.java` | JSON 解析后新增 XML 回退解析；按注册表名字分派 tool/action；参数值类型还原；`toolProtocol` / `actionProtocol` 明确禁止 XML 包裹 |
| `spring-api/src/main/java/com/opensca/api/config/JsonSupport.java` | 新增 `readValue(String)`：泛型 JSON 入口，用于还原参数里的嵌入 JSON（`readMap` / `readList` 会把数字数组解析成空） |
| `spring-api/src/test/java/com/opensca/api/ai/CopilotServiceXmlProtocolTest.java` | 新增 10 个用例（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文） |

**未改动**：`opensca_scanner/.../internal_copilot.py` 的 `MAX_MESSAGE_CHARS`（工作区里 8000 → 20000 的改动是本次任务开始前就存在的，保持原样）。`parseJsonCall` 的接受规则逐字节等价（仅把围栏剥离抽成 `stripFence` 供两种协议共用）。

### 2.1 解析流程（chat 循环优先级不变）

```
answer ──► parseActionCall ──► JSON 且含 action 键        → 动作（终态，提案）
                        └──► XML 信封 且 名字在注册表里   → 动作
             │
             └─ null ──► parseToolCall ──► JSON 且含 tool 键 → 工具
                                    └──► XML 信封 且 名字不在注册表 → 工具
```

- 动作仍先于工具、动作仍为终态；`actionsEnabled=false` 时根本不调用 `parseActionCall`，关闭态行为不变。
- tool / action 的分派**只依赖** `CopilotActionRegistry.find(NAME)`（不硬编码名字）：注册表增删动作时这里不用改，也不会出现「提示词里没有、解析器却认识」的分叉。

## 3. XML 信封的精确接受规则（反误判不变式）

去围栏（` ```json ` / ` ```xml `）与首尾空白后，整段文本必须**匹配且仅匹配**下面两个锚定正则之一：

```
^<tool_call>\s*<function=NAME>\s*(PARAMS)\s*</function>\s*</tool_call>$
^<function=NAME>\s*(PARAMS)\s*</function>$
NAME   = [A-Za-z0-9_.:-]+
PARAMS = 零个或多个 <parameter=KEY>VALUE</parameter>（DOTALL，值可跨行）
KEY    = [A-Za-z0-9_.:-]+
```

**第二道闸**：信封体去掉全部 `<parameter=…>…</parameter>` 后必须只剩空白（`.strip()` 后为空）。因此 `<function=x>一段解释</function>` 不是调用。

### 为什么不会在散文上误判

| 输入 | 结果 | 原因 |
| --- | --- | --- |
| `要这样写：<tool_call><function=…>…</function></tool_call>，我会去取数。` | 不是调用 | `^` 锚点要求开头就是 `<tool_call>` / `<function`，前置散文使其不成立 |
| `<tool_call>…</tool_call>\n以上是示例，需要我执行吗？` | 不是调用 | `$` 前只允许空白；尾部散文使其不成立 |
| `<function=findings.stats>你好</function>` | 不是调用 | 信封体不是参数列表（第二道闸） |
| `例如 {"tool":"findings.stats","args":{"projectId":3}} 就是一个调用示例。` | 不是调用 | JSON 路径仍要求整段以 `{` 开头、以 `}` 结尾且含键名 |
| 线上快照（整段就是一个信封） | 调用 | 完全匹配 |

与 JSON 路径共享同一条原则：**只有整个回答恰好是一个调用载荷时才算调用**；差别只是 XML 侧多了一道「信封体只允许参数」的结构校验。

## 4. 参数值的类型推导

`typedValue(raw)` 先 `strip()`（XML 排版会把值写成 `\n55\n`，那不是模型意图；而 `requireValidReviewStatus` 刻意不 trim，留着就会误拒），再按顺序判定：

1. `[…]` / `{…}` → `json.readValue` 解析成真实集合；解析失败**保留原字符串**（不猜、不"修"成看似合法的数据），交给下游 fail-closed 拒绝；
2. `true` / `false`（忽略大小写）→ `Boolean`；
3. `-?\d{1,18}` → `Long`（整数）；
4. `-?\d{1,18}\.\d{1,18}` → `Double`（小数）；
5. 其余 → `String`。

嵌入 JSON 的整数递归归一化为 `Long`（Jackson 默认给小整数 `Integer`）：执行侧 `CopilotActionService.frozenFindingIds` 只接受**JSON 数字数组**，字符串 `"[7,8]"` 会被直接判为坏数据拒绝；测试同时钉住「元素是 `Long` 而非 `Integer`」（`containsExactly(7L, 8L)`）。

## 5. 测试

新增 `CopilotServiceXmlProtocolTest`（10 个用例）：

| 用例 | 覆盖 |
| --- | --- |
| `XML工具调用被执行并按真实类型还原参数` | 线上快照原文：`projectId` → `55L`、`severity` → `"high"`，回答不再是裸 XML |
| `XML工具调用容忍xml代码围栏` | ` ```xml ` 围栏 |
| `XML动作调用变成提案且回答是服务端文案` | 注册表命中 → 提案；动作终态（只问模型 1 次）；落库为服务端文案 |
| `XML参数里的JSON数组还原成Long列表` | `findingIds=[7,8]` → `List<Long>{7,8}` |
| `回答里提到XML标签或JSON示例时不被当成调用` | 散文 + XML 示例、散文 + JSON 示例均不执行 |
| `XML信封后面跟着文字时不当作调用` | 信封后带解释 → 不执行、原文返回 |
| `JSON工具调用行为与改造前一致` / `JSON动作调用行为与改造前一致` | JSON 路径零回归 |
| `同一会话第一轮JSON第二轮XML都执行` | 混合格式，两轮各自产生 `toolCalls` |
| `提示词明确要求单个JSON并禁止XML标签` | 工具/动作两段协议都含禁止 XML 包裹的句子 |

TDD 过程：先跑出新用例 **RED**（10 run / 6 failures，失败原因正是「XML 未被解析」「提示词缺少禁令」），实现后 **GREEN**（10/10）。

全量后端套件（命令与基线一致，`JAVA_HOME` 指向 `_tools\jdk-21.0.13.1+2`）：

```
mvn -B -ntp test
Tests run: 491, Failures: 0, Errors: 0, Skipped: 4
BUILD SUCCESS
```

基线 481 run / 0 failures / 4 skipped，+10 为本次新增；**0 failures 保持**。

## 6. 系统提示长度（实测）

在真实装配下（打包知识库 + 默认角色，`systemContent` 即发给上游的 system 消息）用临时探针测量后删除探针：

| 角色 | 系统提示字符数 |
| --- | --- |
| `risk`（无动作清单） | **7429** |
| `remediation`（含动作清单） | **8523** |

- 打包知识库 `ai/copilot-knowledge.md` 实测 **6176** 字符（CRLF；任务描述里的 ~6027 是同一文件按 LF 计）。
- 本次提示词改动：工具协议 +62 字符、动作协议 +62 字符，合计 **+124** 字符，远低于 500 字符的预算，因此改造前为 `risk` 7367 / `remediation` 8399。
- 结论：`remediation` 的提示词（8399，现 8523）**本就超过旧的 8000 上限**——这正是 `MAX_MESSAGE_CHARS` 必须抬到 20000 的原因；现上限留出约 11.5k 余量。扫描器常量未改动。

## 7. 顾虑与后续

1. **`MAX_MESSAGE_CHARS` 的 8000 → 20000 改动仍在工作区、未提交**（不属于本次改动范围）。若本次提交先于它落地，HEAD 上 `remediation` 角色会因 8523 > 8000 被扫描器拒绝——两处必须一起进主干。
2. XML 信封每轮最多解析两次（先动作、后工具各一次），文本很小、代价可忽略；若以后再加协议，可改为「解析一次、按名字分派」，但当前不值得为此重构循环。
3. 未支持 `<tool_call>` 带属性、`<parameter>` 自闭合等变体：线上证据里没有，按 YAGNI 不预置；出现新变体时错误方向是**显式不识别**（原文返回），不会误执行。
4. 未登记的「像动作」名字（如 `<function=finding.delete>`）按约定当工具处理，最终被角色工具白名单拒绝并回灌错误；这与 JSON 路径的 `unknown-action` 拒绝文案不同，但都不会执行写操作。若要求两种格式错误话术完全对齐，需要额外把「工具名不存在」也映射成同一句拒绝文案。
