# Spec：risk（默认）助手可提案扫描动作 —— 2026-12-18

> 批次⑥（动作角色收敛扩展）：risk 助手获准提案三个扫描动作（仓库扫描 / 上传制品扫描 /
> 取消扫描），不再要求用户切到 scan 助手。后端 only：`CopilotActionRegistry.java` +
> `CopilotAgents.java`（含测试）；不触碰 `web/`、`opensca_scanner/`、`CopilotService`。

## 背景与用户意图

risk 是对话的**默认角色**（`CopilotAgents.DEFAULT_ID = "risk"`），但此前它的写动作只有
`customer.create` / `project.create`（批次③）。用户在默认会话里说「帮我执行扫描」
「用之前上传的制品重扫」时，模型只能答「我的写动作仅限创建客户/创建项目」并请用户
切换到扫描诊断助手——这是被实测卡住的路径。发起扫描与建档同属「评估全流程的第一步」，
与 risk 既有的建档动作同一职责面，扩入合理。

## 改动 1 —— 注册表角色收敛（`CopilotActionRegistry.java`）

三组常量由 `Set.of("scan")` 扩为 `Set.of("scan", "risk")`，scan 全部保留（发起/取消扫描
仍是扫描诊断的主责面，两者并列）：

- `SCAN_CREATE_REPO_AGENTS`（`scan.create.repo`）
- `SCAN_CREATE_UPLOAD_AGENTS`（`scan.create.upload`）
- `SCAN_CANCEL_AGENTS`（`scan.cancel`）

权限码不变（`scan:create` / `scan:cancel`），提案与确认同码；其余八个角色的收敛不动
（`report.generate` 仍只归 report；`finding.review` 仍拒 risk）。

## 改动 2 —— risk 工具清单补 `scans.recentUploads`（`CopilotAgents.java`）

没有该工具，risk 面对口头引用的历史制品（「之前上传过的 X 重扫」）拿不到真实
objectKey，只能拒绝——扩动作不扩工具反而卡用户。scan 角色的既有取数链路（先查键 →
逐字引用 → 查不到引导 📎 重传）原样适用。risk 工具清单变为：

```
findings.stats, scans.recent, scans.recentUploads, projects.search, risk.score, risk.scoreHistory
```

## 改动 3 —— risk focus 提示引导（prompt diff）

追加两行（terse，约 340 字符）：

```text
- 你也可以直接提案扫描（仓库/制品扫描、取消扫描）：仓库扫描需先有仓库地址；
  制品扫描需 📎 附件，或先用 scans.recentUploads 按项目/文件名查历史制品的 objectKey
  再生成 scan.create.upload 提案（objectKey 必须来自工具结果，禁止拼造；
  查不到时引导用户 📎 重新上传）。
- 模糊扫描请求给两条可复制示例句引导：仓库扫描示例：「请为项目 <id> 发起对 <仓库地址> 的仓库扫描」；
  制品扫描示例：点输入框左侧 📎 上传制品后说「请评估我刚上传的制品，项目用 <id>」。
```

示例句与 scan 角色同款（用户在两个助手间切换时口径一致）。

## 改动 4 —— PROMPT_CAP 12000 → 12500（实测裁决）

risk 的动作清单从 2 条变 5 条，动作协议按动作线性增长（每动作一条 id+说明+JSON 参数
schema，约 700 字符），**结构增长 +2075**；新增引导只占 ~340。即使删光引导 risk 也到
~11986，逼近 12000——裁提示词救不回这个量级，与批次②③的提额先例一致。取 12500 的
依据：仍远低于 scanner 的 20000 单条硬上限（risk 实测 12326，余量 7674 ≈ 硬上限 38%）。

五角色实测（`CopilotPromptSizeTest` 打印）：**risk 12326（新最坏，+2075）** /
scan 11471 / remediation 10250 / report 10072 / asset 10165——全部 < 12500。

## 测试

| 测试 | 断言 |
| --- | --- |
| `CopilotActionRegistryTest#批次2动作的角色收敛` | risk 对三个扫描动作 `belongsToAgent=true`；compliance/license/supplier/asset/dependency/... 仍 false |
| `CopilotActionServiceUploadScanTest#上传扫描动作已登记且scan与risk角色可提案` | risk 对 `scan.create.upload` 允许（原为 false 的断言翻转） |
| `CopilotAgentsTest#新增角色工具面独立` | risk 工具清单含 `scans.recentUploads`（containsExactly 更新） |
| `CopilotAgentsTest#历史制品清单工具只属于scan与risk角色` | 原「只属于 scan」的断言收敛为 scan+risk，其余八角色仍 false |
| `CopilotAgentsTest#risk角色提示包含历史制品重扫的取数指引` / `#risk角色提示包含扫描提案的引导示例` | focus 含取数链路与示例句 |
| `CopilotServiceActionTest#risk角色输出的扫描动作照常提案` | 行为面：risk 输出 `scan.create.repo` 载荷 → `proposedAction` 返回卡片、`propose("risk",…,"scan.create.repo",…)` 被调用、answer 是服务端文案、动作清单注入且不含 `finding.review` |

## 验证

- **TDD**：先改测试确认 RED（四类 44 run / 7 failures——恰好全部落在新/翻转的断言上）
  → 改主代码 → GREEN（44/44）。
- **提示体积守卫**：`CopilotPromptSizeTest` 先 RED（risk 12326 > 12000）→ 提额 12500
  带文档化依据 → GREEN（6/6）。
- **全量门禁**：`mvn -B -ntp test` → **Tests run: 1161, Failures: 0, Errors: 0, Skipped: 4**
  （基线 1158 + 本批次新增 3 个用例：CopilotAgentsTest 两个提示断言、
  CopilotServiceActionTest 一个行为断言；其余类用例数不变）。

## 已知残留（不在本批次范围）

`CopilotService.buildAgentRoster()` 的指路行「发起/取消扫描请切到『扫描诊断助手』」对
risk 而言已不完全准确（risk 现在自己就能提案扫描）。该行在 `CopilotService` 内，本批次
明确不动 `CopilotService`；风险提示里已有「你也可以直接提案扫描」的优先引导，模型读到
role 提示与分工清单并存时以更具体的角色行为为准（待后续批次微调措辞）。

## 影响面与回滚

改动 = 注册表三个常量 + risk 定义（工具/提示）+ `PROMPT_CAP` 与六处测试；无迁移、
无新权限码、无控制器/存储路径变化。回滚 = revert 本提交，`CopilotPromptSizeTest` 的
12500 随之回退。
