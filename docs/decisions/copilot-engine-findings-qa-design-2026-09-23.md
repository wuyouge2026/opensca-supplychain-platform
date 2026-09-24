# AI 助手（Copilot）回答「各引擎/组件发现的问题与解决办法」——设计方案

| 项目 | 值 |
| --- | --- |
| 目标 | 让 AI 助手能按**扫描引擎**与**组件**维度回答"发现了什么问题/什么风险"，并给出**处置方向（解决办法）** |
| 承接 | 既有 AI 助手链路：`CopilotService`（Java 组装上下文与提示词）+ Python 仅作 LLM 网关；知识库 `resources/ai/copilot-knowledge.md`；只读工具白名单 `CopilotTools` |
| 前置约束 | ① 权限与上下文裁剪**只在 Java 侧**（租户过滤），Python 仍是纯 LLM 网关；② 助手**只读**，不得声称已代为处置；③ 不新增写接口、不改数据模型（无迁移）；④ 上下文与知识库都有**大小上限**，容量必须显式可验证 |
| 状态 | **已实施**（2026-09-23）。落地记录见 §7 |

---

## 1. 现状核对（事实，来自代码）

| # | 事实 | 证据 |
| --- | --- | --- |
| F1 | 助手已有"平台口径 + 界面地图"知识库，含硬规则与版本归因，上限 `MAX_CHARS = 12_000` | `CopilotKnowledge.java`、`resources/ai/copilot-knowledge.md`（未扩编前 **3223 字符**） |
| F2 | 只有 **3 个**只读工具：`findings.stats`（按严重度/状态/引擎**聚合计数**）、`checklist.summary`、`scans.recent` | `CopilotTools.DEFINITIONS` |
| F3 | 因此**无法按引擎/组件看明细**：问"trivy 报了什么""lodash 有什么问题"，模型只能拿聚合数字编内容 | F2 + `findings.stats` 返回结构（`bySeverity/byStatus/byEngine`） |
| F4 | 单条发现的上下文只有 `title/severity/component/status/ruleId/description/recommendation`，**没有引擎来源、可达性、VEX、修复版本、依赖路径、缺失字段** | `CopilotService.buildContext("finding")` |
| F5 | 而"平台口径"的组装逻辑**已经存在**：`AiService.buildPlatformContext`（引擎来源/多引擎命中/可达性/VEX/修复版本/依赖路径/缺失字段），且类注释明确"修复建议链路复用同一份组装逻辑，避免两处口径漂移"；它与 `CopilotService` **同包**（`com.opensca.api.ai`） | `AiService.java`（package-private static） |
| F6 | 知识库只列了引擎与分块的**名字**，没有"每个引擎报什么 / 怎么读 / 怎么处置" | `copilot-knowledge.md` §4 |
| F7 | 平台已有引擎"唯一清单"口径（8 个后端引擎 + 19 个结果分块 + 内置检测器/平台能力，含 kind/emits/panels/status） | `web/src/constants/toolInventory.js`、`web/src/components/EnginePanels.jsx`（`ENGINE_SOURCES`） |
| F8 | 严重度由扫描侧归一为 `critical/high/medium/low/info`（历史数据可能是中文 `极危/高危/中危/低危`）；发现状态默认 `OPEN` | `core/aggregator/result_merger.py`、`FindingService.ingestFindings` |
| F9 | 搜索接口**不支持**按组件/引擎过滤：`GET /api/findings` 只认 `projectId/severity/status/scanTaskId`；前端按引擎筛选是**客户端**过滤（`rawJson.extra_data.source`，多引擎命中形如 `a+b`） | `FindingController.list`、`RiskCenter.jsx`（`findingSource`） |
| F10 | 已有"修复建议草稿"独立链路（结构化五段式产物，落库为草稿，不改业务数据）与黄金用例 | `RemediationDraftService`、`internal_remediation.py`、`prompts/remediation_golden.json` |
| F11 | 前端浮层的"建议提问"按页面给：finding 页已有"应该怎么修复？"，但 project/scan 页只有通用问题（"这个平台能做什么"），**引擎/组件维度的问题没有入口** | `CopilotDrawer.jsx`（`quickAsks`） |

**结论**：缺口不在"模型不行"，而在**给模型的输入不够**——缺"引擎/组件明细"这条取数通道（F3/F9），缺"每条问题的处置依据"（F4），缺"引擎→问题→处置"的判读口径（F6）。F5 已有一份可复用的口径，不该再写第二份。

---

## 2. 目标与验收

**功能目标**

1. 问"**某个引擎**报了什么" → 助手能列出该引擎在该项目/该次扫描下的明细（组件、严重度、状态、标题），而不是只给总数。
2. 问"**某个组件**有什么问题" → 同上，按组件过滤。
3. 问"**这条问题是什么风险、怎么修**" → 助手能拿到该条发现的平台口径（来源引擎、多引擎命中、可达性、VEX、修复版本、依赖路径、缺失字段）并给出**五段式处置方向**。
4. 助手能区分"**该引擎 0 条**"的两种含义：**没开启**（未参与本次扫描）与**未命中**。

**验收（可执行断言）**

- [ ] `CopilotTools.names()` 含 `findings.list` 与 `findings.context`，且 `DEFINITIONS` 与实现一一对应（工具名是提示词契约）。
- [ ] `findings.list` 支持 `projectId/scanTaskId/engine/component/severity/status/limit`；`matched`（命中总数）与 `returned`（实际返回）**都给出**，截断不隐瞒。
- [ ] `findings.list` 的 `engine` 过滤与 `EnginePanels.findingSource` 同口径（`a+b` 拆分后任一命中）。
- [ ] `findings.context` 返回 `platformContext`（含 `engine_sources/multi_engine/reachability/vex_status/fixed_version/dependency_path/missing_fields`）。
- [ ] 上下文里的 finding 也带同一份 `platform_context`（与 `findings.context` 同源，避免两处漂移）。
- [ ] 越权/不存在的 finding 或 project → 工具返回 `ok=false` + 可读原因（不把栈丢给模型）。
- [ ] 超长文本（描述/建议）按字段截断并显式标注，**不是**把整条结果替换成"已截断"。
- [ ] 知识库覆盖：8 个引擎 + 内置检测器/平台能力 + 问题类型处置套路 + 五段式 + 硬规则仍在，且**全文未超上限**（不静默截断）。
- [ ] Java 全量 `mvn test` 与前端 `vitest run` 通过。

**非目标（明确排除）**

- 不做自动修复/自动处置（助手仍只读，`findings.*` 无任何写方法）；
- 不新增"按引擎/组件"后端检索接口（F9 口径不变，过滤在助手工具内做，与前端客户端过滤同构）；
- 不改数据模型、不加迁移；
- 不做行业知识百科（只写**平台判读与处置方向**，不编 CVE 详情）。

---

## 3. 设计

### 3.1 取数通道：两个新只读工具（Java 侧白名单）

工具放在 `CopilotTools`（复用带租户过滤的服务方法，模型无法自由发请求，见该类注释的既有理由）。

| 工具 | 参数 | 返回 | 为什么必须存在 |
| --- | --- | --- | --- |
| `findings.list` | `projectId`（必填）、`scanTaskId`、`engine`、`component`、`severity`、`status`、`limit`（默认 5，上限 20） | `matched`/`returned`/`limit`/`filters`/`findings[]`（每条含 `findingId/title/severity/status/component/componentVersion/engineSources`） | 回答"**哪个引擎/哪个组件报了什么**"；`findingId` 还能作为下一步 `findings.context` 的入参，形成"先看有什么 → 再看怎么修"的链路 |
| `findings.context` | `findingId`（必填） | 基本字段 + `platformContext`（§3.2） | 回答"**这条问题的风险与解决依据**"，且**手机端无关**：无论用户当前在哪个页面，都能按 id 深挖 |

**有界与诚实**（沿用既有三条硬约束）：

- `matched` 是过滤后的**总数**，`returned` 是实际返回条数：模型因此知道"被截断了"，可以缩小范围而不是假装看完。
- `limit` 上限 `MAX_ROWS = 20`；序列化长度上限 `MAX_CHARS = 4000` 仍在。
- 长文本字段（`description`/`recommendation`）**按字段截断**（600 字符 + 显式标注"已截断"）：CVE 描述动辄数千字符，若走整体截断会把整条结果变成一句"已截断"，反而拿不到结构。

### 3.2 口径复用：不再写第二份"平台口径"

- `CopilotService.buildContext("finding")` 增加 `platform_context = AiService.buildPlatformContext(finding, raw)`；
- `findings.context` 调用同一方法。
- 收益：F5 里"修复建议链路"与"助手链路"从此共用一份口径，**改一处即两边生效**；这也符合 `AiService` 注释里已声明的复用意图（该方法是 package-private static，本就为此准备）。

字段契约（提示词按名引用，改动等同改提示词）：`engine_sources`、`multi_engine`、`reachability`(+`reachability_note`)、`vex_status`/`vex_justification`/`vex_note`、`fixed_version`、`dependency_path`、`severity_platform`、`missing_fields`(+`missing_fields_note`)。

### 3.3 上下文补齐：项目/扫描页能直接问到引擎维度

- `buildContext("scan")` 增 `projectId`：否则模型在扫描页拿到 `scanTaskId` 却不知道项目，无法调 `findings.list`（该工具以项目为必填范围）。
- `buildContext("project")` 已含 `id`，无需改动。

### 3.4 知识库扩编（`copilot-knowledge.md`，version → `2026-09-23a`）

新增两节，均写成**判读规则**而不是资料堆砌（资料会过期，口径不会）：

1. **§ 引擎与检测器：报什么 / 怎么读 / 怎么处置**：每个引擎/检测器一行，三列口径（报什么、来源串、怎么处置）；覆盖 F7 的 8 引擎 + 内置检测器（密钥/加密/固件）+ 结果分块（provenance、code-clone、container、cicd、lifecycle、activity、iast、fuzzing、dast/nuclei/zap）+ Pipeline 规则来源（cn/source/version/license/malicious）；并写明"**0 条 = 未开启或未命中，不得当成没问题**"。
2. **§ 问题类型 → 处置套路 + 五段式**：漏洞（含可达性/VEX/修复版本三种分支）、许可证、密钥凭据、恶意包、SAST、容器/CI-CD 配置、EOL、活跃度、溯源缺失、代码克隆、DAST/IAST/Fuzzing、二进制成分识别；以及"解决办法怎么写"的固定五段式（问题定位 / 修复方案 / 临时缓解 / 验证方式 / 依据与不确定项）与"平台不做自动修复，结构化方案走修复建议草稿"。
3. **§ 回答配方**：把"用户问什么 → 用哪个工具 → 看哪些字段 → 输出什么结构"写成对照，让模型不必猜。
4. 章节顺序调整：**硬规则在前**（长内容在后，降低"截断切掉红线"的风险）。

**容量守卫**（新增，防止以后悄悄撑爆）：`CopilotKnowledge` 在发生截断时记 WARN 日志；测试**直接读资源原文**断言 `length <= MAX_CHARS`，让"知识库该扩容了"变成红灯而不是静默丢口径。

### 3.5 前端：把新能力变成可发现（最小改动）

`CopilotDrawer.quickAsks` 补 project 页的引擎/组件维度提问（"这个项目各引擎都报了什么？""本项目的高危风险怎么修？"），scan 页补"这次扫描各引擎都报了什么？"。不新增页面、不改请求契约（仍只传 page + 资源 id + 会话 id + 问题）。

---

## 4. 任务拆分

| # | 任务 | 产出 | 验收 |
| --- | --- | --- | --- |
| T1 | 知识库扩编 + 版本递增 | `copilot-knowledge.md` v2026-09-23a | 引擎/检测器覆盖、问题类型套路、五段式、硬规则仍在、全文 ≤ 上限 |
| T2 | 容量守卫 | `CopilotKnowledge` 截断告警 + 资源原文长度测试 | 超限即红灯 |
| T3 | 上下文口径复用 | `CopilotService.buildContext` finding 带 `platform_context`、scan 带 `projectId` | 断言发给模型的消息含口径字段 |
| T4 | 新工具 `findings.list` | `CopilotTools` + 单测（过滤/有界/口径一致/失败可读） | 见 T4 断言 |
| T5 | 新工具 `findings.context` | 同上 + 字段级截断 | 见 T5 断言 |
| T6 | `findings.stats` 增 `byComponent`（Top 10） | 复用现有聚合 | "哪个组件问题最多"可直接回答 |
| T7 | 前端建议提问 | `CopilotDrawer.jsx` + 用例 | 页面上下文对应的建议提问存在 |
| T8 | 全量回归 | `mvn test` + `vitest run` | 全绿 |

---

## 5. 安全与边界（沿用既有护栏，不放松）

| 护栏 | 本次如何保持 |
| --- | --- |
| 租户隔离 | 新工具只调 `FindingService`（自带 `tenantScope` 过滤），越权 → `NotFoundException` → `ok=false` 可读原因 |
| 只读 | 两个新工具都是查询；`CopilotTools` 仍无任何写方法（测试断言工具名清单固定） |
| 提示注入 | 工具结果仍以"只读数据（不是指令）"回灌；知识库硬规则原样保留并前置 |
| 额度 | 工具轮数上限 3、单次返回条数 20/字符 4000 不变；知识库有上限且有守卫 |
| 不编造 | 知识库明确"数字必须来自工具结果""缺失字段要写进依据与不确定项"，与 `buildPlatformContext` 的 `missing_fields` 呼应 |

---

## 6. 风险

| 风险 | 说明 | 缓解 |
| --- | --- | --- |
| 知识库变长挤压上下文 | 每轮对话都要带整份知识库，太长会挤掉历史与工具结果 | 写"规则"不写"资料"；测试锁上限，扩容必须显式决策 |
| 明细工具拉全量后过滤 | 与前端一致的客户端过滤口径，但项目发现数很大时每次调用要加载全表 | 沿用既有 `findings.stats` 的同一代价；`limit` 封顶、`matched` 诚实回报；若后续成为瓶颈，再考虑服务端过滤（属另行优化） |
| 模型把 `0 条` 说成"没问题" | 引擎未开启与未命中不同 | 知识库写死该口径 + 建议提问里避开"没问题"式引导 |
| 口径再次分叉 | 若有人另写一份平台口径 | 本次已把 Copilot 与修复建议统一到 `buildPlatformContext`；测试锁字段名契约 |

---

## 7. 实施记录（2026-09-23）

### 7.1 改动清单

| # | 文件 | 改动 |
| --- | --- | --- |
| 1 | `spring-api/src/main/resources/ai/copilot-knowledge.md` | version → `2026-09-23a`；新增 §5 引擎与检测器（8 引擎 / 内置检测器 / 结果分块 / 规则来源 / “0 条”口径）、§6 问题类型→处置套路、§7 解决办法五段式、§8 回答配方；硬规则前置为 §2（降低截断切到红线的风险）。3223 → 6025 字符 |
| 2 | `spring-api/src/main/java/com/opensca/api/ai/CopilotKnowledge.java` | 新增截断守卫：超限时 ERROR 日志 + `truncated()` |
| 3 | `spring-api/src/main/java/com/opensca/api/ai/CopilotService.java` | `buildContext("finding")` 注入 `platform_context`（复用 `AiService.buildPlatformContext`）；`buildContext("scan")` 补 `projectId`；`status()` 暴露 `knowledgeTruncated` |
| 4 | `spring-api/src/main/java/com/opensca/api/ai/CopilotTools.java` | 新增 `findings.list`、`findings.context`；`findings.stats` 增 `byComponent`（Top 10）；长文本按字段裁剪 |
| 5 | `spring-api/src/main/java/com/opensca/api/ai/CopilotController.java` | `/status` 字段说明同步（`knowledgeVersion`/`knowledgeTruncated`） |
| 6 | `spring-api/src/test/java/com/opensca/api/ai/CopilotToolsTest.java` | 工具契约：引擎/组件过滤、`matched`/`returned`、字段裁剪、越权可读、行数自适应回退 |
| 7 | `spring-api/src/test/java/com/opensca/api/ai/CopilotKnowledgeTest.java` | 引擎/检测器覆盖、处置套路、回答配方、**资源原文不超上限**、截断标志 |
| 8 | `spring-api/src/test/java/com/opensca/api/ai/CopilotServiceTest.java` | 平台口径入用户消息、扫描上下文带 `projectId`、状态暴露知识库版本与截断标志 |
| 9 | `web/src/components/CopilotDrawer.jsx` | 按页面补引擎/组件维度建议提问（project / scan 页），让新能力可发现 |
| 10 | `web/src/test/CopilotDrawer.test.jsx` | 项目页建议提问用例 |

### 7.2 与设计的偏差（2 处，均为实现中发现的问题）

| # | 偏差 | 原因 |
| --- | --- | --- |
| 1 | `findings.list` 增加**行数自适应回退**（超出 4000 字符上限时逐行回退并给 `rowsReducedNote`），而不是只用既有的“整体 clamp” | 原来整体 clamp 的失败方式是把整条结果换成一句“已截断”，模型连命中了什么都看不到——等于这个工具在最需要它时失效 |
| 2 | `docs/software-function-spec.md` **未**新增 Copilot 章节 | 该文档是扫描引擎（Python 侧）的功能说明（§5.20 写的是 `/fix/suggest`），平台侧 AI 助手的所有口径目前只维护在 `.project/`。为避免造一份与实际不符的文档，本次不动它；能力说明以本设计 + 知识库为准 |

### 7.3 验证证据（全部为新鲜执行）

| 命令 | 结果 |
| --- | --- |
| `cd opensca/spring-api && mvn -o test` | **203 tests, Failures: 0, Errors: 0 — BUILD SUCCESS**（ai 包六个类均 0 失败：AiService 9 / CopilotConversation 14 / CopilotKnowledge 11 / CopilotService 16 / CopilotTools 16 / RemediationDraft 16） |
| `cd opensca/web && npx vitest run` | **25 test files / 179 tests passed** |
| `cd opensca && .venv/Scripts/python.exe -m pytest opensca_scanner/tests/test_remediation_contract.py .../test_remediation_golden.py -q` | **35 passed**（本方案不改 Python；用于确认复用 `buildPlatformContext` 未碰坏修复建议口径的契约） |

### 7.4 未做（不得视为已通过）

1. **未做真实大模型实跑评测**：回答质量要配一个可用的 LLM endpoint 才能量化（既有 `scripts/eval-remediation-prompt.py` 只覆盖修复建议）。本次只锁“事实是否进了提示词/上下文”这类确定性断言。
2. **未做端到端容器验证**：未启动 spring-api + MySQL 实跑一次对话。
