# Copilot 智能体：安全作业全覆盖（三批次实施与端到端验证报告）

日期：2026-12-15
目标：让 AI 助手（Copilot）能调用「安全作业」的全部功能。

## 成果总览

| 批次 | 内容 | 提交 | 测试增量 |
|---|---|---|---|
| ① 只读查询 | 9 个新工具（合规 3 / 评分 2 / SBOM / 证据 / 修复建议 / 按资产查风险）+ `assets.list` 升级暴露 `assetId` | `73998886` | 676→695 |
| ② 写动作·报告与扫描 | `report.generate`（标准/综合双路由）/ `scan.create.repo` / `scan.cancel`；V30 `report:export` 权限 | `a40ad5c6` | 695→725 |
| ③ 写动作·建档与整改 | `customer.create` / `project.create` / `remediation.generate` / `asset.create`（`AssetService.createAsset` 已存在，照实接入） | `c30915f3` | 725→750 |

全部写动作走既有 **提案（冻结目标+TTL 10min）→ 确认卡 → 执行 → 审计 `source:"copilot"`** 流水线；权限逐动作判定（PermissionGuard 口径）；提示词上限 9000→12000（rationale 写进测试），五角色实测最坏 9118，余量 ~2900。

## 覆盖矩阵（智能体 vs 安全作业 9 组）

| 安全作业组 | 智能体能力 |
|---|---|
| 客户与项目 | ✅ `projects.search` + `customer.create` / `project.create`（写） |
| 供应商 | ✅ `supplier.risk` |
| 资产梳理 | ✅ `assets.list` / `findings.byAsset` / `graph.deps` / `asset.create`（写） |
| 技术评估 | ✅ `scans.recent` / `scan.diagnose` / `license.policy` + `scan.create.repo` / `scan.cancel`（写；上传扫描因聊天无文件通道不可提案） |
| 管理评估 | ✅ `checklist.summary` + `compliance.baselines/controls/check`（4 基线切换、等保 71 项、历史扫描检查） |
| 整改与防护 | ✅ `review.status` / `remediation.list` / `findings.stats/top` + 既有 `finding.review/retest`（写）+ `remediation.generate`（写） |
| 报告交付 | ✅ `reports.list` + `report.generate`（写，标准/综合） |
| 统一评分 | ✅ `risk.score` / `risk.scoreHistory` |

未纳入（有意）：VEX 声明（管理员专属合规豁免）、权限/用户管理、上传扫描（无文件通道）。

## 端到端实测（部署后）

1. **状态**：`/ai/copilot/status` → `actionsEnabled: true`，risk 智能体工具 21 个
2. **聊天驱动建档全链路**：
   - 问「请帮我创建一个名为「e2e-智能体客户3」的客户」→
     助手答复「已准备好提案…请在界面上确认后执行」+ `proposedAction` 卡（冻结 name/code，TTL 到期时间）
   - `POST /ai/copilot/actions/{proposalId}/confirm` →
     `{"executed": true, "results": [{"ok": true, "customerId": 4, "name": "e2e-智能体客户3", ...}]}`
   - **数据核验**：客户 id=4 已真实创建
   - **审计核验**：`COPILOT_ACTION_EXECUTE`（source=copilot）+ `CUSTOMER_CREATE` 两条审计齐全
3. V30 已应用（`report:export | 报告导出`），后端 750 run / 0 failures

## 已知边界

- 建档动作目前只挂在默认 `risk` 智能体（扩角色改注册表一行）
- 客户名搜索只按名称包含匹配（多命中即拒绝，未做编号搜索）
- 上传扫描、VEX、用户权限管理不在助手范围
- 前端确认卡对批次②③新动作的 `summary`/`preview` 字段渲染属既有卡片逻辑，如需差异化展示另做
