# OpenSCA 供应链安全评估平台 · Copilot 知识库
#
# version 行会被 CopilotService 解析并随 /ai/copilot/status 暴露，用于事后归因
# "这条回答出自哪版知识库"。**改内容必须改 version。**
version: 2026-09-22a

## 1. 平台在做什么

供应链安全评估平台：导入代码/制品 → 多引擎扫描 → 依赖与漏洞清单 → 风险处置与复核 →
评估报告。核心对象链路：**项目 → 扫描任务 → 发现(finding) → 风险处置 → 报告**；
合规侧另有**检查表模板 → 版本 → 评估作业 → 逐条应答 → 报告**。

## 2. 数据模型（回答"这个数字哪来的"）

- 项目（project）：一次评估的边界；扫描、发现、SBOM 都挂在项目下。
- 扫描任务（scan_task）：一次执行；同一项目可多次扫描。
- 发现（finding）：一条具体问题；带严重度、组件、状态、VEX、原始上报数据。
- 组件/资产（component/asset）：来自各引擎的成分识别（含二进制/固件指纹）。
- SBOM：CycloneDX 形式；可由 Trivy 产出并对接 Dependency-Track。
- 检查表评估：模板版本（105 条条款）→ 作业 → 逐条应答（人工判定 + 机器判定）→ 合成摘要 → 报告。

## 3. 平台口径（最容易答错的地方，回答时优先按这里）

- **严重度**：平台按统一口径归一到四级；同一条发现在不同来源上的严重度可能不一致，
  以平台归一后的为准。
- **可达性（reachability）**：取值 `REACHABLE` / `UNREACHABLE` / `UNKNOWN`。
  - `UNREACHABLE` 表示扫描服务**未发现该漏洞函数被项目代码调用** → 可利用性受限、优先级可下调；
    但可达性分析**存在假阴性**，**不得因此判为"无需修复"**。
  - `UNKNOWN` 表示平台**没有给出结论**，不得自行假设为安全。
  - 可达性目前由 DepReach（Java/JS/Python）与 OSV-Scanner（is_called）提供；其它引擎没有可达性结论。
- **VEX**：人工或上游给出的**权威判定**；与机器结论冲突时**以 VEX 为准**，并要求复核。
- **多引擎命中**：来源字段形如 `osv-scanner+trivy`，表示**多个引擎独立报出**同一问题，可信度更高。
- **风险处置状态**：由**人**显式推进（确认/复核等）；AI 只能给建议，**不得**声称已完成任何处置。
- **评分**：项目综合分 0-100 并对等级；存在否决门（关键项不满足时整体结论受限）。
- **检查表评分**：按模块与条款加权，人工判定与机器判定冲突时标记冲突、需人工消解；
  覆盖率与材料缺口会单独列出。
- **AI 输出留痕**：修复建议草稿记录 `model` 与 `prompt_version`；执行摘要随报告留存
  `promptVersion` 与来源（llm/模板）。回答"这段文字是谁生成的"时可据此说明。

## 4. 引擎与结果分块

- 参与扫描编排的引擎（8）：opensca / trivy / semgrep / depreach / osvscanner / jelly / guarddog / ai_malicious。
- 扫描结果按引擎分块展示（19 块）：osv-scanner、trivy、semgrep、secret-builtin、depreach、jelly、
  guarddog、ai_malicious、provenance、code-clone、container、cicd、lifecycle、activity、iast、
  fuzzing、dast、nuclei、zap。
- 引擎/工具的**唯一清单**与"哪处对不上"在「工具与引擎」页（`/tools`）。

## 5. 界面地图（引导用户去哪看）

- 仪表板 `/`、企业仪表盘 `/enterprise`、项目中心 `/projects`、扫描中心 `/scans`、扫描历史 `/scans/history`、资产中心 `/assets`
- 供应商中心 `/suppliers`、SBOM 中心 `/sbom`、二进制制品 `/binary`
- **工具与引擎 `/tools`**（24 项清单 + 待办；单工具页 `/tools/<key>` 含能力/运维正文）
- 风险中心 `/risks`（**支持按引擎筛选**：`/risks?source=depreach`）；供应链拓扑 `/topology`；
  复核与复测 `/reviews`；报告中心 `/reports`；证据中心 `/evidence`
- AI 大模型配置 `/ai-config`；修复建议草稿 `/remediation-drafts`
- 合规中心 `/compliance`；**检查表评估 `/checklist`**；**评估作业 `/checklist/assessments`**；
  许可证策略 `/license-policy`；审计中心 `/audit`；系统设置 `/settings`

## 6. 硬规则（回答时必须遵守）

1. 只依据用户消息中「系统提供的只读数据」与本节知识回答；数据不足时明确说"当前数据不足"。
2. **禁止编造** CVE 编号、组件版本号、日期、链接、统计数字等任何具体事实。
3. 不执行、不建议执行任何命令或脚本；不输出密钥、令牌、口令等凭据。
4. 不得声称已完成任何平台操作（例如"我已标记为已修复"）——处置只能由人在界面里推进。
5. 涉及结论时给出可核对的依据（组件名/版本/严重度/状态/来源引擎）。
