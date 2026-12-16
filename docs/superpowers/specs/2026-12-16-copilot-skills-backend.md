# Copilot 渐进式披露技能机制（批1-A 后端）

日期：2026-12-16 ｜ 范围：`spring-api/`（前端渲染由批1-B 并行负责）｜ 状态：已实现

## 1. 机制概要

CyberStrikeAI 式渐进式披露，适配本平台的约束（提示词 12000 字符上限、工具结果回灌
8000 字符上限）：

- **知识库正文（`ai.copilot.knowledge`，≤12KB）仍是常驻基础层**——每次对话都注入，
  行为不变；
- **技能正文不再进提示**。系统提示只追加一个紧凑**技能目录**：`## 可用技能` 标题 +
  每技能一行 `- <name>: <description>`；目录硬上限 2000 字符，超限按序装填并追加
  「目录过长已截断」标注；
- 模型需要详细步骤时调用 **`skill` 工具**（参数 `name`），完整技能包 JSON
  （manifest/SKILL.md 全文/分节/附件清单）作为工具结果回灌（计入 8000 字符上限）；
- 模型需要跑诊断脚本时调用 **`skill_script` 工具**（`{skill, script, args?}`），
  直接执行**不经人工确认**（用户裁决），但闸门全硬性生效（见 §4）；
- `skill` / `skill_script` 计入工具轮数（MAX_TOOL_ROUNDS=3 内），与其它只读工具一致。

## 2. 存储与解析

- 目录：默认 `<workdir>/copilot-skills/`，配置 `opensca.copilot.skills-dir`；
  每技能一个子目录，`SKILL.md`（YAML front matter **恰好两个键** `name`/`description`，
  未知键校验失败并列出键名）+ 可选 `scripts/`、`refs/`；`.runs/<时间戳>/` 为脚本输出
  spool 根。
- 解析（`CopilotSkillPackage`）：front matter（name `[a-z0-9-]+`、description ≤200 字符、
  SKILL.md ≤200KB）、正文按 `## ` 分节（截断预览单元）、文件清单（相对路径 + 字节数 +
  是否脚本）。损坏技能在列表里标 `valid=false` + 原因，不拖垮整页。
- 出厂技能（首次访问自动落盘，已存在不覆盖——管理员改动不被升级抹掉）：
  1. `platform-operations`（平台操作地图：页面路径 + 引擎清单 + 回答纪律）
  2. `dengbao-baseline-guide`（等保三级要点：否决门 / 材料缺口 / 结论口径）
  3. `license-compliance-playbook`（许可证处置：传染性 / 义务 / 判定步骤 / 边界）
  4. `finding-triage-playbook`（风险研判：CONFIRMED≠已修复 / 复测闸门 / 优先级 / VEX 边界）
  每个 SKILL.md ≤6KB，内容从知识库与角色提示提炼；知识库本体保持常驻不变。

## 3. 端点（`/api/ai/copilot/skills`）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/skills` | 登录 | 摘要列表（name/description/fileCount/scriptCount/updatedAt/valid） |
| GET | `/skills/{name}` | 登录 | 完整包（= `skill` 工具返回，同源） |
| GET | `/skills/{name}/files/{*path}` | 登录 | 附件字节（穿越 → 400 可读；缺失 → 404） |
| GET | `/skills/stats` | 登录 | 使用统计（copilot_skill_stats 全行） |
| POST | `/skills`（JSON）/`/skills/multipart`（SKILL.md + files[]） | ADMIN | 创建；审计 `COPILOT_SKILL_CREATED` |
| PUT | `/skills/{name}` | ADMIN | 更新（先全量校验再落盘，不留半成品）；审计 `COPILOT_SKILL_UPDATED` |
| DELETE | `/skills/{name}` | ADMIN | 删除（目录整体移除）；审计 `COPILOT_SKILL_DELETED` |

审计 target_type=`copilot_skill`，`AdminGuard.requireAdmin()` 与
`CopilotKnowledgeController` 同口径。

## 4. 脚本执行闸门（`CopilotSkillScriptRunner`，用户裁决：直接执行、无人工确认）

补偿性闸门全部硬性生效：

1. **路径**：脚本必须位于该技能 `scripts/` 目录内；`..`/绝对路径/符号链接逃逸 →
   canonical-path 校验拒绝（`resolveInside`，可读 400 语义）；
2. **解释器白名单**（按扩展名）：`.py→python`、`.ps1→powershell -NoProfile
   -ExecutionPolicy Bypass -File`、`.sh→bash`、`.bat/.cmd→cmd /c`；其它拒绝；
   参数逐个传给 `ProcessBuilder`，无 shell 拼接注入面；
3. **超时**：120s（测试可注入短超时）到点 `destroyForcibly()` 杀整棵进程树，
   结果带 `timedOut:true`；
4. **输出**：stdout/stderr 各保留头 8KB + 尾 8KB，中间以 `[输出截断，共 N 字节]` 标记；
   全文 spool 到 `copilot-skills/.runs/<时间戳>-<随机>/stdout.log|stderr.log`，
   `outputSpoolPath` 写进工具结果（相对路径，排障可取全文）；
5. **环境**：白名单仅 PATH/SystemRoot/ComSpec/TEMP/TMP/LANG/HOME——**OPENSCA_*
   一律不带**（LLM Key/MinIO 凭据/内部令牌零泄漏面）；工作目录 = 技能根目录；
6. **并发**：平台级信号量 2；第 3 个并发立即返回可读 429 语义（`busy:true`），不排队；
7. **留痕**：每次执行审计 `COPILOT_SKILL_SCRIPT_EXEC`
   （detail: source=copilot, skill/script/args/exitCode/durationMs/outputBytes/ok/
   outputSpoolPath）；统计表按 exitCode==0 记 success/failed。

LLM 看到的结果形态：`{skill, ok, exitCode, stdout(≤8KB head), stderr(≤8KB tail),
durationMs, outputSpoolPath?}` 或 `{ok:false, error}`（闸门拒绝，进程未启动）。

## 5. 统计（V34）

`copilot_skill_stats(name PK, total, success, failed, last_used_at)`；`CopilotSkillStats`
UPSERT 累加（`ON DUPLICATE KEY UPDATE`），聚合而非逐次落行（明细在审计流水）；
表缺失静默降级（统计不参与业务判断）。回滚脚本
`V34__copilot_skill_stats.rollback.sql`（提示备份后 DROP）。

## 6. 提示词接线

- `systemContent()`：知识库 → 角色提示 → 工具协议 → 动作协议 → **技能目录段** →
  助手分工（顺序不变式：目录在动作之后、分工之前）；
- `CopilotAgents.allows()`：`PRIVILEGED_TOOLS = [skill, skill_script]` 全角色特批
  （元能力，不进各角色 tools 列表——10 处维护点收敛为 1 处）；
- 工具定义进 `CopilotTools.DEFINITIONS`（结构化 tool calling 与文本兜底同源）；
- `CopilotPromptSizeTest` 保留 12000 上限，新增「技能目录在提示里」断言。

## 7. 测试（纯 JUnit5 + Mockito + AssertJ，无 Spring 上下文）

- `CopilotSkillPackageTest`（7）：front matter 合法/未知键拒绝/名字规范/描述超限/
  200KB 超限/缺键/缺 front matter；
- `CopilotSkillServiceTest`（19）：列表排序与计数、损坏技能标记、读取、NotFound/名字
  非法、附件中文路径、穿越（`../`、`..\`、绝对路径、符号链接条件跳过）、CRUD 全路径、
  出厂技能部署与不覆盖、≤6KB、URL 名守卫；
- `CopilotSkillScriptRunnerTest`（12）：扩展名白名单、穿越、scripts/ 位置、技能缺失、
  环境白名单（无 OPENSCA_*）、正常执行+审计+统计、非零退出、超时强杀（2s 注入）、
  head+tail+spool、并发 2 上限、工作目录、解释器缺失；
- `CopilotSkillStatsTest`（6）：UPSERT 参数、失败计数、缺表降级、列表、空名忽略；
- `CopilotSkillStatsMigrationTest`（4）：V34 结构/UPSERT 语义/无破坏/回滚；
- `CopilotSkillControllerTest`（8）：列表、详情、中文附件、穿越 400、非 ADMIN 403、
  multipart 创建、更新删除、统计包装；
- `CopilotSkillToolsTest`（9）：skill 工具完整包+统计、缺参数、skill_script 委托、
  全角色可用、提示含目录不含正文、结构化请求带工具定义、目录 2000 截断。

## 8. 已知边界与后续

- skill_script 的脚本参数经 `ProcessBuilder` 直传（无注入面），但**脚本内容本身**是
  技能作者的代码——ADMIN 上传即执行，与知识库在线编辑同一信任级别，审计留痕是唯一防线；
- 并发上限为单实例内存信号量；多副本部署时为每副本 2（文档化行为，非全局 2）；
- spool 目录 `.runs/` 无自动清理（体量 = 输出上限 16KB/次 × 执行次数，量级无害），
  后续可挂对话留存清理任务；
- 目录段静态方法 `skillDirectoryForPrompt` 为纯函数可测；Spring 装配走
  `@Autowired(required=false)` setter，既有 12 参构造器签名未动（全部既有测试零改动）。
