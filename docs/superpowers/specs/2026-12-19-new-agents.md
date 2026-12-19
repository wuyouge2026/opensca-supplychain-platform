# 新增 4 个智能体（2026-12-19）

## 调研依据（互联网成熟供应链评估工具）

- **OWASP Dependency-Track**（OWASP 旗舰项目，20k+ 组织）：
  - Inventory：从 CycloneDX BOM 建立组件清单，覆盖库/框架/容器/OS/固件；
  - Analysis：多漏洞源持续匹配、EPSS 优先级排序、上游完整性校验；
  - Governance：策略表达式引擎、自动分诊、违规阻断构建；
  - Workflow：Produce → Ingest → Analyze → Monitor → Respond（SBOM/VEX/VDR 消费与产出）。
- **SLSA**（Supply-chain Levels for Software Artifacts，OpenSSF 主导）：
  - 聚焦来源证明（provenance）、构建完整性、防篡改；SLSA 等级语言；
  - 「source → build → platform」的分层保证；provenance 是起点。
- **OpenSSF Scorecard**：
  - 18 项自动化检查（整体安全实践 / 源码风险 / 构建风险）；
  - 示例：维护活跃度、安全策略、依赖更新工具、CI 测试、SAST、分支保护、
    危险工作流、代码审查、固定依赖、令牌权限、签名发布、许可证、二进制制品。

## 平台现状映射

平台现有 10 个智能体（risk / compliance / remediation / license / scan / supplier /
asset / dependency / tracking / report）与 22 个只读工具。对照上述框架，平台已有能力可支撑
「SBOM 透明化、来源证明/哈希留档、漏洞研判排序、上游供应商健康度」四类角色，
且不需要新增工具（全部复用现有只读工具）。

## 新增智能体（共 4 个，全部 `analysis` 组、只读、无写动作）

| id | 名称 | 描述 | 工具集 | 对标 |
|---|---|---|---|---|
| `sbom` | SBOM 透明化助手 | 解读 SBOM 清单、组件构成与证据产出（CycloneDX 口径） | sbom.list, assets.list, findings.byAsset, projects.search, evidence.list | Dependency-Track inventory/SBOM |
| `provenance` | 溯源与可信验证助手 | 解释来源证明缺失、制品指纹与 SLSA 口径 | findings.stats, findings.top, scans.recent, projects.search, evidence.list | SLSA provenance / 完整性 |
| `triage` | 漏洞研判助手 | 按严重度、可达性与多引擎命中给出处置优先级 | findings.top, findings.stats, review.status, risk.score, projects.search | Dependency-Track EPSS/优先级 + VEX 口径 |
| `upstream` | 上游健康度助手 | 评估供应商与上游组件的维护健康度与依赖集中风险 | supplier.risk, assets.list, graph.deps, findings.stats, projects.search | OpenSSF Scorecard 上游健康视角 |

诚实边界（写进各角色 focus，防幻觉）：

- provenance 引擎只做「来源证明文件存在性」检查，**不做密码学验签**（cosign 未接入），
  不得声称已完成签名验证；「缺来源证明」≠「已被篡改」。
- 平台没有 OpenSSF Scorecard 的 18 项检查数据，upstream 角色不得编造分数，只能给近似信号并标注
  「据平台数据推断，非 Scorecard 评分」。
- KEV/EPSS 字段只在工具返回时引用，不得编造；VEX 是最终权威判定。

## 改动文件

- `spring-api/src/main/java/com/opensca/api/ai/CopilotAgents.java`：
  新增 4 个 `Definition`（id/名称/描述/focus/group/tools），类注释「十个角色」→「十四个角色」。
- `spring-api/src/test/java/com/opensca/api/ai/CopilotAgentsTest.java`：
  `hasSize(10)`→`hasSize(14)` + id 清单；新增 4 角色工具集断言；历史制品工具负例清单补 4 角色；
  「每个角色都有非空角色提示」补 4 角色。
- `spring-api/src/test/java/com/opensca/api/ai/action/CopilotActionRegistryTest.java`：
  只读角色清单补 4 个新角色（均不得提案写动作——`belongsToAgent` 断言 false）。
- `spring-api/src/test/java/com/opensca/api/ai/CopilotPromptSizeTest.java`：
  系统提示长度循环纳入 4 个新角色（全部 < PROMPT_CAP 12500 且 < scanner 20000）。

## 测试

`mvn -B -ntp test -Dtest=CopilotAgentsTest,CopilotPromptSizeTest,CopilotActionRegistryTest,CopilotServiceToolbarTest,CopilotServiceActionTest`
→ **53 tests / 0 failures / BUILD SUCCESS**。
前端无需改动（AgentPage 从 `/capabilities` 的 `agent.agents` 动态渲染，自动出现 4 个新角色）。
