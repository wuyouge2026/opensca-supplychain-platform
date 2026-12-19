# 阶段编排助手实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 给「阶段门禁助手」(stages) 装上写动作（stage.transition / evidence.add / exception.create + 4 个既有动作授权），让它能推动七阶段评估闭环；vex 获得 exception.create。

**Architecture:** 全部写路径复用既有提案→用户确认→审计机制（CopilotActionRegistry ActionDef + CopilotActionService proposal/execute 两个 switch）；门禁在确认执行时由 ProjectStageService.changeStatus 服务端校验，AI 无法绕过；对话附件证据走新增 addFromUpload（MinIO uploads/ → evidence/ 复制落位 + 重算哈希）。

**Tech Stack:** Spring Boot 3.3.5 / Java 21 / JUnit5+Mockito；前端 React 18 + MUI（仅标签表增量）。

**Spec:** `docs/superpowers/specs/2026-12-19-stage-orchestration-agent-design.md`（v2，含构建者校验修正与三项用户拍板：搬移附件 / 提案侧限 ADMIN / 纳入 BLOCKED）

## Global Constraints

- 三个新动作全部 `maxBatch=1`、`permission="project:edit"`（与端点 `@RequirePermission` 逐字一致；权限字典无 ADMIN 码，ADMIN 是角色绕行）。
- 状态白名单：`PENDING / IN_PROGRESS / COMPLETED / BLOCKED`（没有 NOT_STARTED——那是 VEX 域的值，照抄必 400）。
- 门禁失败语义：执行器 catch `GateRejectedException` → 补调 `recordGateRejection`（note 留痕 + `PROJECT_STAGE_GATE_REJECTED` 审计）→ 包装 `StateConflictException` 抛出；**提案保持 PENDING**（先例 executeScanCancel :1553）。禁止折成行内 ok=false（confirm 会误标 EXECUTED，产出「已执行但什么都没改」的假卡）。
- exception.create：服务内 `AdminGuard.requireAdmin()` 是真正闸门（ProjectExceptionService.create :121），执行器不重复造层；**提案侧**做 ADMIN 前置判定（用户拍板）：非 ADMIN 可读拒绝、不产出提案（这是第一个按角色拦提案的动作）。
- evidence.add file 形态只走新增 `addFromUpload`（uploads/ 源 → evidence/{tenant}/{project}/{stage}/ 落位 → SHA-256 重算 → 20MB 上限 → 审计 source=copilot）；禁止把 uploads/ 键直接登记（回读只认 evidence/ 前缀，将永远不可下载）。
- objectKey 必须逐字来自本轮附件声明（先例 scan.create.upload registry :437-438 提示词措辞）；提案冻结不 statObject，执行时 MinIO statObject 兜底 404 可读（先例 ScanService :1563-1575）。
- 参数限长写进 argsSchema：note≤500、owner≤120、reason/compensation≤500、approver≤80、description≤300（服务层 normalize 会 400，schema 先挡）。
- 提案侧预检失败 = 可读拒绝（不产出提案）；确认侧失败 = 提案保持 PENDING + 可读错误。两条路径语义不得混。
- 提示体积：`CopilotPromptSizeTest` 最坏循环已含 stages/vex，PROMPT_CAP=13500；focus 重写后实测，超限按先例提 cap 并留批次注释（批次⑧；scanner 硬上限 20000）。
- 提交信息中文一行（仓库惯例）；禁止 push、docker、改 pom；子代理禁止派生子代理。
- 测试命令（本机 ESG profile 自动激活）：`mvn -f spring-api/pom.xml test "-Dtest=<类清单>" -DfailIfNoTests=false`，配 `$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'`、`$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'`；`CopilotSkillToolsTest` 被 ESG 排除不算失败。

## Review Focus

1. **门禁被卡的确认**：用户确认一个 COMPLETED 流转但门禁失败——预期：提案回 PENDING 可撤回、阶段状态未变、note 有「门禁未过」留痕、审计有 PROJECT_STAGE_GATE_REJECTED；绝不出现「已执行」卡。→ Task 4 步骤 1。
2. **非 ADMIN 的例外链路**：USER 提例外 → 提案侧即拒（引导找管理员）；若绕过提案侧直达确认 → 403 可读 + PENDING。→ Task 3 步骤 1 / Task 4 步骤 1。
3. **拼造 objectKey / 越界 stageNo / 跳步流转**：提案全部可读拒绝，不产生卡。→ Task 3 步骤 1。
4. **validUntil=昨天 / riskLevel=「高」**：提案拒绝（早失败优于确认 400）。→ Task 3 步骤 1。
5. **attachments 的 evidence 下载**：addFromUpload 产出的证据必须能走 `openDownload`（evidence/ 前缀）下载，SHA-256 与 MinIO 实物一致。→ Task 1 步骤 1。

---

### Task 1: 服务层地基 —— validateTransition 提 public + addFromUpload

**Files:**
- Modify: `spring-api/src/main/java/com/opensca/api/project/ProjectStageService.java:657`（validateTransition private→public，javadoc 加「Copilot 提案侧预检复用」）
- Modify: `spring-api/src/main/java/com/opensca/api/project/ProjectStageEvidenceService.java`（新增 addFromUpload）
- Test: `spring-api/src/test/java/com/opensca/api/project/ProjectStageEvidenceServiceTest.java`（若无则新建，参照同包既有服务测试风格）

**Interfaces:**
- Produces: `public void validateTransition(String current, String target, int stageNo, long projectId)`（原签名不变，仅可见性）；`public Map<String, Object> addFromUpload(long projectId, int stageNo, String objectKey, String description)` —— 返回 addManual 同款证据行 Map；objectKey 非 `uploads/` 前缀 → IllegalArgumentException「objectKey 必须来自对话附件声明（uploads/ 前缀）」；对象 >20MB → 与 addManual 同文案超限错误；审计 detail `source=copilot`、`uploadedObjectKey` 原键与落位键都记。

- [ ] **Step 1: 写失败测试**：addFromUpload 三条——(a) happy path：mock MinIO 拉 uploads/ 对象（≤20MB）→ 断言 evidence/ 新键落位、行字段（stageNo/description/size/sha256/source=copilot）、审计一次；(b) objectKey 无 uploads/ 前缀 → IllegalArgumentException 文案；(c) 对象 statObject 404 → NotFoundException「可能已被清理，请重新上传」（先例文案）。
- [ ] **Step 2: 跑测试确认 RED**（编译错误=RED1，行为失败=RED2）
- [ ] **Step 3: 实现**——落位键复用现有 evidence/{tenant}/{project}/{stage}/ 组装逻辑（读 addManual 的私有方法，能提就提，不能提就在 addFromUpload 内组装）；SHA-256 流式计算复用现有 :619-645 逻辑。
- [ ] **Step 4: 跑测试 GREEN** + `ProjectStageServiceTest`（若存在）确认 validateTransition 可见性改动无回归。
- [ ] **Step 5: Commit** `git add <files> && git commit -m "阶段证据支持从对话附件落位（addFromUpload）+ 转移校验提public"`

### Task 2: 注册表 —— 3 个 ActionDef + 授权集

**Files:**
- Modify: `spring-api/src/main/java/com/opensca/api/ai/action/CopilotActionRegistry.java`
- Test: `spring-api/src/test/java/com/opensca/api/ai/action/CopilotActionRegistryTest.java`

**Interfaces:**
- Consumes: Task 1 的服务签名（仅 javadoc 描述引用，无编译依赖）。
- Produces: 常量 `STAGE_TRANSITION="stage.transition"`、`EVIDENCE_ADD="evidence.add"`、`EXCEPTION_CREATE="exception.create"`；`Set<String> STAGE_TRANSITION_AGENTS=Set.of("stages")`、`EVIDENCE_ADD_AGENTS=Set.of("stages")`、`EXCEPTION_CREATE_AGENTS=Set.of("stages","vex")`；`belongsToAgent(actionId, agentId)` 三元链扩展；argsSchema/params 按 spec 动作表逐字段（stage.transition：projectId int 必填、stageNo int 1-7 必填、status 枚举四值必填、owner/note 可选；evidence.add：kind 枚举 link/file 必填、linkUrl/objectKey 按 kind 条件必填写进 schema 描述、description 可选；exception.create：projectId 必填、findingId 可选、riskLevel 枚举四值必填、reason/compensation/approver/validUntil 必填）。

- [ ] **Step 1: 写失败测试**：照 :98-110 全角色反例风格——授权矩阵（stages 三动作全 true；vex 仅 exception.create；其余 14 角色 × 3 动作全 false；**既有四动作 scan.create.repo/scan.create.upload/finding.retest/report.generate 对 stages 变 true、原授权角色不变**）；permission 三动作 == `project:edit`；status params 枚举 == `PENDING,IN_PROGRESS,COMPLETED,BLOCKED`；argsSchema 文本与 params 必填集一致性（既有同款断言）；HITL：三动作不在任何自动确认清单（HitlTest 风格，清单∩新动作=空）。
- [ ] **Step 2: RED**
- [ ] **Step 3: 实现 ActionDef ×3 + 常量 + 授权集 + belongsToAgent 扩链**（照 SCAN_CREATE_REPO 的 description 风格写「提案≠执行、需用户确认」措辞）；**既有动作授权扩展**：`SCAN_CREATE_REPO_AGENTS`/`SCAN_CREATE_UPLOAD_AGENTS`/`FINDING_RETEST_AGENTS`/`REPORT_GENERATE_AGENTS`（以实际 Set 变量名为准）各追加 `"stages"`——对应 CopilotActionRegistryTest 既有断言同步（risk/scan 等原授权不变，仅新增 stages）。
- [ ] **Step 4: GREEN**（`CopilotActionRegistryTest` + `CopilotToolsTest` 回归——registry 改动会影响 actionProtocol 计数类断言，若有按 10 动作硬编码的计数断言一并更新为 13 并注明）
- [ ] **Step 5: Commit** `git commit -m "动作注册表新增阶段流转/补证据/例外审批三动作"`

### Task 3: 提案侧 —— proposal 3 case + 预检

**Files:**
- Modify: `spring-api/src/main/java/com/opensca/api/ai/action/CopilotActionService.java`（proposal switch :261 后加 3 case + 3 个 propose 方法）
- Test: `spring-api/src/test/java/com/opensca/api/ai/action/CopilotActionServiceProposeTest.java`（按既有 propose 测试风格）

**Interfaces:**
- Consumes: Task 2 常量；`ProjectStageService.listStages/evaluateCompletionGate/validateTransition(public)`；`ProjectExceptionService` 的 findingId 归属校验口径（requireFindingInProject 语义，提案侧只做可读预检）。
- Produces: 三提案方法（实现者命名，如 `proposeStageTransition(Map frozen, ...)`）产出与既有 proposal 同构的 Map（frozen 参数 + summary + preview 行）。

- [ ] **Step 1: 写失败测试**：(a) stage.transition——stageNo 0/8 拒绝；status=NOT_STARTED 拒绝（防 VEX 域混入）；PENDING→COMPLETED 跳步拒绝（validateTransition 抛出的消息透出）；COMPLETED 目标 + evaluateCompletionGate 失败 → preview 携带可读失败清单（但提案是否放行：**放行**，让用户看到失败清单后自己决定改走补证据/例外，confirm 时服务端再拦——此为设计决定）；(b) evidence.add——kind=file 且 objectKey 非 uploads/ 前缀拒绝；kind=link 缺 linkUrl 拒绝；description>300 拒绝；(c) exception.create——**非 ADMIN 会话 → 可读拒绝不产提案**；validUntil=昨天拒绝；riskLevel=「高」拒绝（白名单四值）；findingId 不属于该项目拒绝。
- [ ] **Step 2: RED**
- [ ] **Step 3: 实现**——ADMIN 前置判定读 TenantContext 当前会话角色（找 CopilotActionService/相关类里已有的 actor/roles 取法；若无处可取，经 AuthService 会话用户，实现时按现有 propose 方法取 actor 的方式来）；预检失败抛 IllegalArgumentException（全局异常处理转 400 可读，与既有 propose 失败同路径）。
- [ ] **Step 4: GREEN** + 既有 propose 测试回归。
- [ ] **Step 5: Commit** `git commit -m "三新动作提案侧预检（转移合法性/门禁预览/例外ADMIN前置/附件键防拼造）"`

### Task 4: 执行侧 —— execute 3 case + 门禁 PENDING 语义

**Files:**
- Modify: `spring-api/src/main/java/com/opensca/api/ai/action/CopilotActionService.java`（execute switch :1305 后加 3 case + 3 执行器 + 构造器追加 ProjectStageService/ProjectStageEvidenceService/ProjectExceptionService 三 bean——现 14 bean 先例 executeCustomerCreate :1578 证明 TenantScope 型服务可用）
- Test: `spring-api/src/test/java/com/opensca/api/ai/action/CopilotActionServiceConfirmTest.java`（既有 confirm 测试风格）

**Interfaces:**
- Consumes: Task 1 两个服务方法；Task 2/3 的 frozen 参数结构。
- Produces: 执行结果 rows（与既有执行器同构：动作名 + ok/明细行）。

- [ ] **Step 1: 写失败测试**：(a) stage.transition 成功 → 断言 changeStatus 被调、审计 PROJECT_STAGE_STATUS_CHANGED detail 含 fromStatus/toStatus；(b) **门禁拒绝 → recordGateRejection 被调 + StateConflictException 抛出 + 提案保持 PENDING**（mock changeStatus 抛 GateRejectedException 带失败清单；断言 note 留痕参数、异常消息含全部失败项）；(c) evidence.add link → addManual 等价链路被调、审计 source=copilot；file → addFromUpload 被调；objectKey 拼造在提案已拦、此处 statObject 404 → 可读失败 + PENDING；(d) exception.create → projectExceptionService.create 被调（服务内 AdminGuard 抛 ForbiddenException 的 mock 场景 → 403 可读 + PENDING 不 MARK_EXECUTED）。
- [ ] **Step 2: RED**
- [ ] **Step 3: 实现**——严格按 Global Constraints 的门禁失败语义与先例 executeScanCancel 的异常路径；execute switch default 分支不动。
- [ ] **Step 4: GREEN** + confirm 既有回归 + `CopilotActionRegistryTest` 回归。
- [ ] **Step 5: Commit** `git commit -m "三新动作执行器接入（门禁拒绝保持PENDING+留痕，证据落位，例外走服务层ADMIN闸门）"`

### Task 5: 角色提示 —— stages 更名编排助手 + focus 重写 + vex 矛盾修正

**Files:**
- Modify: `spring-api/src/main/java/com/opensca/api/ai/CopilotAgents.java`（stages name「阶段门禁助手」→「阶段编排助手」、description、focus 重写；vex focus 例外句修正）
- Modify: `spring-api/src/main/java/com/opensca/api/ai/CopilotService.java`（AGENT_ROSTER 指路行核对——stages 不在硬指路行，确认 roster 描述自动更新即可）
- Test: `spring-api/src/test/java/com/opensca/api/ai/CopilotAgentsTest.java`、`CopilotPromptSizeTest.java`

**Interfaces:**
- Consumes: Task 2 动作常量（focus 文本里引用动作名）。

- [ ] **Step 1: 改断言（RED）**：CopilotAgentsTest stages 展示名/描述断言更新；新增 focus 内容钉住——stages focus 必含「stages.list」「stage.transition」「evidence.add」「exception.create」「提案≠执行」「BLOCKED」「objectKey」；vex focus 必含「exception.create」「ADMIN」且**不再含**「助手不代做」（矛盾句删除）；全角色 focus 非空循环保持。
- [ ] **Step 2: RED 跑**（focus 断言失败）
- [ ] **Step 3: 重写 focus**——stages 编排链路：先 stages.list 看进度与门禁失败 → 缺证据提 evidence.add（link 直接登记；file 先让用户 📎 上传附件再引用 objectKey）/ 被例外豁免场景提 exception.create（ADMIN 确认）→ 服务阶段用 scan.create.repo/upload、finding.retest、report.generate → stage.transition 推进（COMPLETED 前预览门禁；BLOCKED 标卡要把原因写 note）；vex：例外起草提案（ADMIN 确认执行）+ VEX 口径。
- [ ] **Step 4: PromptSizeTest 实测**——跑 `CopilotPromptSizeTest`，记录 stages/vex 新长度；≤13500 则只更新注释数据；超限提 cap（批次⑧注释，先例链 + scanner 20000 依据）。
- [ ] **Step 5: GREEN + Commit** `git commit -m "阶段编排助手提示重写（编排链路+动作指引）+ vex 例外口径修正"`

### Task 6: 前端 —— preview 中文标签

**Files:**
- Modify: `web/src/pages/copilot/CopilotDrawer.jsx`（`PREVIEW_FIELD_LABELS` :190-210 表增补：stageNo→阶段、status→目标状态、objectKey→附件对象键、linkUrl→链接、riskLevel→风险级别、reason→原因、compensation→补偿措施、approver→审批人、validUntil→有效期至；`FINDING_ACTION_IDS` 不动）
- Test: `web/src/.../CopilotActionCard.test.jsx`（构建者指认的卡片测试文件，实现时以实际路径为准）

- [ ] **Step 1: 写失败测试**：三个新 actionId 的卡渲染——中文标签出现（用 stageNo/riskLevel 样例参数）、非 finding 动作不渲染「上限 5」文案、门禁 409 错误文案透出。
- [ ] **Step 2: RED**（`npx vitest run <测试文件>` 于 web/）
- [ ] **Step 3: 补标签表**
- [ ] **Step 4: GREEN + web 全量测试**（`npm --prefix web run test` 或等价命令，先例 94 文件 769 用例基线只增不减）
- [ ] **Step 5: Commit** `git commit -m "提案卡补三新动作中文预览标签"`

### 收尾（根会话执行，非子代理任务）

全仓 grep 复核（"stage.transition"/授权清单/roster）→ 任务评审（review-package + 双轴评审子代理）→ `docker compose build spring-api && up -d --force-recreate` → 真实 API e2e（agents=16 含更名、stages 角色对话提案 stage.transition 真卡→确认→门禁失败回 PENDING 留痕→补证据/例外链路、PROMPT 实测、web 构建 + restart web）→ 知识库 version bump（§9/§10 补编排能力，PUT 生效）+ 技能 exception-approval-playbook 更新 → push。
