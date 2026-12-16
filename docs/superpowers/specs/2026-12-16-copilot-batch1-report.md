# 批 1 交付报告：Copilot 渐进式披露技能 + SSE 流式（对齐 CyberStrikeAI 对话架构）

日期：2026-12-16
目标文档：`D:\CyberStrikeAI\.project\manual\对话功能与技能调用逻辑分析.md`
用户裁决：技能脚本**直接执行**（无人工确认，硬闸门约束）；分两批推进，本批为批 1。

---

## 一、交付内容

### 1. 渐进式披露技能机制（`f4d26421` + `8373f43c`）

对齐 CyberStrikeAI §3「两级披露」模式：

| 层 | 实现 |
|---|---|
| 第一级（常驻） | 系统提示只注入紧凑目录（`## 可用技能` 每行 name+description，2000 字符硬上限超限截断标注）——知识库正文 ≤12KB 保持常驻不变 |
| 第二级（按需） | `skill` 工具返回完整包 JSON（SKILL.md 全文 + sections + 文件清单），计入工具轮数与 8000 回灌上限 |
| 脚本执行 | `skill_script` 工具（内部 `skill.script`）直执行，10 角色全量特批 |
| 存储 | `copilot-skills/<name>/SKILL.md` + `scripts/`、`refs/`；front-matter 仅 name/description，越权键校验拒绝 |
| 管理 | GET 列表/完整包/附件（穿越 400）/stats；POST/PUT/DELETE 仅 ADMIN + 审计 |
| 统计 | V34 `copilot_skill_stats`（UPSERT 聚合），缺表静默降级 |
| 出厂技能 | platform-operations / dengbao-baseline-guide / license-compliance-playbook / finding-triage-playbook（首访自动落盘，各 ≤6KB 中文实战口径） |

**脚本直执行闸门**（无人工确认，硬约束替代）：
- 路径必须 canonical 在技能 `scripts/` 内（防穿越/符号链接）
- 解释器扩展名白名单（.py/.ps1/.sh/.bat/.cmd），ProcessBuilder 直传无 shell 注入面
- 120s 强杀进程树；输出头尾各 8KB + `[输出截断，共 N 字节]` + `.runs/` spool 全文
- 环境白名单（OPENSCA_* 零泄漏）；并发信号量 2（429 语义）
- 审计 `COPILOT_SKILL_SCRIPT_EXEC`（source=copilot）+ 统计

### 2. SSE 流式 + 过程时间线（`400cd004` + `94896417`）

对齐 CyberStrikeAI §2.2「事件回传 + process_details 落库」：

- 端点 `GET /api/ai/copilot/chat/stream`（SseEmitter，同拦截器/租户口径）：`phase(thinking) → tool_call{args masked} → tool_result{ok,rows,durationMs} → phase(answer) → answer_delta → done{conversationId,durationMs,process,proposedAction?}`，异常 `error{message}`；`kind` 恒为 data JSON 首键；300s 上限
- `/chat` 契约字节兼容（共享 orchestrate 编排）
- V35：`copilot_message.process_json MEDIUMTEXT + duration_ms`（时间线随消息同次落库，200 条封顶）；`GET /conversations/{id}` 回带解析后的 process（旧数据宽容）
- 掩码：args 与时间线统一按 key/token/secret/password 整词匹配递归打码
- 前端：fetch+ReadableStream 解析（跨块缓冲）；`CopilotTimeline` 实时高亮（「调用工具 risk.score」「工具完成 · N 条 · 210ms」）+ 持久化折叠条；流中断自动降级旧 POST 并提示；提案卡仅 done 渲染
- **诚实声明**：phase/tool 事件逐轮实时；`ScannerBusinessClient` 仅阻塞 postMap（无流式上游），`answer_delta` 为收尾一次性全文——管道已具备增量语义，接 scanner 流式后即真增量

## 二、部署过程中发现并修复的 4 个阻断（同一根因家族）

**Spring 6.1 多构造器必须显式标注主构造器**——两个子代理各自新增双构造器类（测试便利构造器），漏标 `@Autowired` → 容器起不来。逐个暴露：

| 类 | 现象 | 修复 |
|---|---|---|
| `CopilotConversationService` | `NoSuchMethodException: <init>()` | 补 `@Autowired`（`c941…`） |
| `CopilotSkillScriptRunner` | 同上 | 补 `@Autowired` |
| `CopilotController` | 同上 | 补 `@Autowired` |
| `LoginThrottle` | 全仓扫描补发现 | 补 `@Autowired` |

（`ProjectRiskScoreService` 12-15 已修过并写了 javadoc，但两个子代理都没读到——已在全部 5 个类的 javadoc 里互相引用，构成防御网。）

**SSE 虚拟线程丢租户上下文**：`runStream` 搬进虚拟线程后没带 `TenantContext`（ThreadLocal）→ 编排内所有租户判定失败，实测 admin 也 403「需要管理员权限」。修复：请求线程捕获 `SessionUser`，编排线程 `set()` 回放 + finally `clear()`（`d63e6630`）。**全仓扫描确认无其他风险类**。

## 三、端到端实测（部署后，全通过）

| 场景 | 结果 |
|---|---|
| 1. 技能列表 | 4 个出厂技能 + 目录描述正确 |
| 2. 聊天触发技能加载 | 问题提到研判口径 → 模型调用 `skill` 工具 → 按加载的 finding-triage-playbook 内容总结（「CONFIRMED ≠ 已修复…」）✅ |
| 3. 上传带脚本技能 | JSON 体 PUT（含 name 字段）200；文件穿越/类型白名单由 12 条闸门单测覆盖 |
| 4. 聊天驱动脚本直执行 | `skill_script` 执行 health-check/scripts/check.sh → **退出码 0，stdout `HEALTH-OK cpu=12% mem=43%`**，AI 正确转述 ✅（注：容器内无 cmd/python，.cmd 不可用属 Linux 容器预期，.sh/.py 可用） |
| 5. SSE 流式 | 事件序列 `phase → tool_call(risk.score) → tool_result(ok) → phase → answer_delta → done`，conversationId=168，11.6s ✅ |
| 6. 统计落库 | `copilot_skill_stats`: health-check total=6 success=1 failed=5（前 5 次失败是 .cmd 探测期）、finding-triage-playbook 1/1 ✅ |
| 7. 审计落库 | `COPILOT_SKILL_SCRIPT_EXEC` 6 条 ✅ |

## 四、门禁

| 项 | 结果 |
|---|---|
| 后端 | **971 run / 0 failures / 4 skipped**（880 → +91） |
| 前端 | **71 文件 / 568 测试 / 0 失败**（549 → +19），typecheck/eslint/build 全绿 |
| 部署 | spring-api healthy，V34/V35 已应用，实测全过 |
| 仓库 | 远端=本地=`d63e6630` |

## 五、已知边界与批 2 入口

- `answer_delta` 目前是收尾全文（上游无流式）；批 2 若接 scanner 流式即变真增量
- 脚本执行信任级别 = ADMIN 上传即执行（与知识库在线编辑同源，审计是唯一防线）
- 并发信号量是单实例口径；`.runs/` spool 无自动清理（每次 ≤16KB，量级无害）
- SSE 经反代需 `proxy_buffering off`（nginx 侧后续补）
- **批 2（待批）**：deep 模式委派（主代理 + task 工具 + 子代理 .md 定义）+ token/技能调用统计页面
