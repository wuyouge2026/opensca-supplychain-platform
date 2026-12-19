# 阶段编排助手（stages 写动作扩容）设计 · 2026-12-19（v2，构建者校验 + 用户拍板后修订）

## 意图与背景

「阶段门禁助手」（stages，2026-12-19 上线）目前只能**看**七阶段（stages.list）。本设计让它能**推**七阶段：提案阶段流转、补证据、起草例外审批，并可调度扫描/复测/报告动作服务于阶段目标——「看进度 → 门禁被卡 → 看原因 → 提例外/补证据 → 推阶段」在对话内闭环。

写路径全部复用既有提案→用户确认→审计机制（CopilotActionService 冻结参数 + 一次性确认 + source=copilot 审计）；门禁由服务端在**确认执行时**校验（ProjectStageService.changeStatus 内 evaluateCompletionGate），AI 无法绕过。

## 目标 / 非目标 / 反目标

- **目标**：stages 更名「阶段编排助手」，获得 3 个新写动作 + 4 个既有动作授权；vex 获得 exception.create。
- **非目标**：不动默认角色（risk）；不加新智能体；不做批量流转；不改门禁判定逻辑与例外豁免 SQL。
- **反目标（失败形态）**：提案卡把「已提案」说成「已执行」；objectKey/阶段号拼造；例外未经确认落库；门禁失败被吞成成功；非 ADMIN 拿到确认必败的例外卡。

## 方案取舍

- **A（选定）**：扩展现有 stages 角色——读写同角色、单入口。
- B（否决）：另建「编排」角色——职责重叠、选择器更挤。
- 动作档位：**编排档**（基础 + 复用既有扫描/复测/报告动作）+ **exception.create**（用户拍板）。

## 动作集（全部 maxBatch=1，提案→确认→审计）

| 动作 | 风险级 | permission | 参数 | 执行侧 | 授权角色 |
|---|---|---|---|---|---|
| `stage.transition` | MEDIUM | `project:edit` | projectId, stageNo(1-7), status(**PENDING/IN_PROGRESS/COMPLETED/BLOCKED**，含标卡/解卡——用户拍板), owner?(≤120), note?(≤500) | `ProjectStageService.changeStatus`；**门禁失败：执行器 catch GateRejectedException → 补调 recordGateRejection（note+审计 PROJECT_STAGE_GATE_REJECTED）→ 包装 StateConflictException**，提案保持 PENDING 可撤回 | stages |
| `evidence.add` | LOW | `project:edit` | projectId, stageNo, kind(link/file), linkUrl?(link 必填), objectKey?(file 必填，须 uploads/ 前缀、来自本轮附件声明), description?(≤300) | link 走 `addManual` 等价链路；**file 走新增 `addFromUpload`（用户拍板：从 MinIO 拉 uploads/ 对象→复制落位 evidence/{tenant}/{project}/{stage}/→重算 SHA-256→沿用 20MB 上限→审计 source=copilot）** | stages |
| `exception.create` | HIGH | `project:edit` | projectId, findingId?, riskLevel(critical/high/medium/low), reason(≤500), compensation(≤500), approver(≤80), validUntil(YYYY-MM-DD，≥今天) | `ProjectExceptionService.create`（**服务内 AdminGuard.requireAdmin 是真正闸门**，执行器不重复造层）；**提案侧按用户拍板做 ADMIN 前置判定**：非 ADMIN 直接可读拒绝（引导找管理员），不产出必败卡 | stages, vex |
| 既有授权扩展 | — | — | scan.create.repo / scan.create.upload（阶段2）/ finding.retest（阶段6）/ report.generate（阶段7） | 不新造动作，仅扩授权 | + stages |

## 构建者校验修正（v1 → v2）

1. 状态枚举 `NOT_STARTED`（笔误）→ 真实集 `PENDING/IN_PROGRESS/COMPLETED/BLOCKED`；BLOCKED 纳入（用户拍板）。
2. evidence.add「文件/链接两入口」不成立：唯一入口 `addManual(projectId, stageNo, MultipartFile, link, description)`；对话附件拿不到字节流。按用户拍板新增 `addFromUpload`（复制落位 + 重算哈希 + 20MB + evidence/ 前缀可下载）。不采用「直接登记 uploads/ 键」（不可下载、绕校验）与 v1-only 链接方案。
3. permission 无 ADMIN 码（ADMIN 是 PermissionGuard 角色绕行）；三动作 permission 统一 `project:edit`（与 ProjectStageController/ProjectExceptionController 端点逐字一致）；ADMIN 闸门=服务内 AdminGuard，提案侧另做前置判定（用户拍板）。
4. 门禁失败不能折成行内 ok=false（confirm 会误标 EXECUTED）→ StateConflictException 包装 + recordGateRejection 留痕，提案保持 PENDING（先例 executeScanCancel）。

## Minor 默认值（构建者代定，采纳）

- 提案侧预检：转移合法性复用 **提为 public 的 `validateTransition`**（不复制规则）；COMPLETED 目标时 `evaluateCompletionGate` 预检、失败清单进 preview；exception.findingId 归属预检（防点确认才 404）。
- `ProjectStageEvidenceService` 不给 addManual 加 source 重载；copilot 路径全部走 `addFromUpload`（审计 source=copilot）。
- 参数限长写进 args schema（note≤500、owner≤120、reason/compensation≤500、approver≤80、description≤300）。
- ActionDef riskLevel HIGH 无枚举校验，直接可用，javadoc 同步。
- 前端 `CopilotDrawer.jsx` 仅补 `PREVIEW_FIELD_LABELS` 中文标签（stageNo/status/objectKey/linkUrl/riskLevel/reason/compensation/approver/validUntil）；卡片主体动态渲染，零结构改动。

## 提示词红线（focus 重写必须同步）

- `CopilotAgents` vex focus 现有「创建/撤销例外由管理员在界面推进，助手不代做」与 stages focus「查例外清单请指路 vex」在本设计落地后自相矛盾：改为「vex/stages 均可起草例外提案（ADMIN 确认执行；非管理员引导找管理员）」。
- stages focus 编排链路：先 stages.list 看门禁失败 → 补证据/提例外/调度扫描复测 → stage.transition；**提案≠执行**（确认卡由用户点头）；objectKey/status/stageNo 禁止拼造；BLOCKED 标卡/解卡要说清「卡住原因进 note」。

## 落点

- 后端：`CopilotActionRegistry`（3 ActionDef + 常量 + schema + `STAGE_TRANSITION_AGENTS`/`EVIDENCE_ADD_AGENTS`/`EXCEPTION_CREATE_AGENTS` 授权集）、`CopilotActionService`（proposal switch L261 / execute switch L1305 各 3 case + 3 执行器 + 构造器 +3 bean：ProjectStageService/ProjectStageEvidenceService/ProjectExceptionService）、`ProjectStageEvidenceService.addFromUpload`、`ProjectStageService.validateTransition` 提 public、`CopilotAgents`（focus 重写 + 矛盾句修正）、`CopilotService` roster 指路核对。
- 测试：CopilotActionRegistryTest（授权矩阵/permission/状态白名单/schema 一致性）、proposal 测试（预检与可读拒绝）、confirm 测试（门禁保持 PENDING+留痕/403/落库/审计）、CopilotAgentsTest、CopilotPromptSizeTest（stages 已在最坏循环，实测钉住）、前端 CopilotActionCard 测试。
- 数据（部署后由根会话 PUT）：知识库 §9/§10 更新（version bump）；技能 exception-approval-playbook 更新。
