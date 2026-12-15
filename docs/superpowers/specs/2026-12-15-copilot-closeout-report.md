# 收尾批次：确认卡适配 + 助手分工 + 数据规模验证

日期：2026-12-15
来源：`aa711a4c` 之后复核出的三个未完成项

---

## 1. 确认卡适配新动作 ✅（`7a19268b`，前端）

**问题（实质缺陷，不只是样式）**：提案卡是给 `finding.review`/`finding.retest` 写的，批次②③的写动作复用它之后：

- 后端为每个新动作都发了 `summary`（如「将创建客户「X」。」），**卡片从不渲染** → 用户看不到要创建什么，却要点「确认执行」；
- 「影响 N 条（上限 5）」「已执行：N 条风险已标记为该状态」是 finding 专属文案，对建档/报告/扫描是假陈述；
- 预览行按 `severity/componentName/title` 拼串，`{name, code}` 这类行渲染成**空条目**。

**修复**：`summary` 醒目展示（无 summary 不渲染，保持 finding 动作字节不变）；按动作族分支文案（新动作「本次执行 1 项」+「已执行：动作名（N 项）」）；预览行按形状渲染（finding 行不变，其余按 `key：value` 拼接，空值跳过）。

**验证**：`CopilotActionCard` 29 例（+7，RED→GREEN）；全量 `npx vitest run` **64 文件 / 516 用例全通过**；typecheck / eslint 0 errors / build 成功（`web/dist` 已刷新）。

## 2. 助手分工清单 ✅（`CopilotService`，后端）

**问题**：10 个助手各持一部分工具。在默认「风险评估助手」里问「有哪些合规基线可选」，实测答「当前数据不足，我不能凭猜测列出」——**没错但用户被卡死**：合规三件套就在「合规评估助手」手里，用户不知道要切。

**修复**：系统提示末尾（近因位置）追加「平台助手分工」清单（10 个助手名 + 一句话职责）与强制指路规则。

**为什么放末尾**：第一版放在提示中段，实测模型仍只答「我这边没有查询合规基线的工具」而不点名该切哪个助手；移到末尾后生效。

**验证**（部署后真实对话）：
- risk 问合规基线 → 「这类问题请切换到 **合规评估助手**」+ 通用口径
- risk 问许可证传染性 → 「应由**许可证合规助手**处理，请在助手选择器中切换」
- compliance 问合规基线 → 实际调用 `compliance.baselines`，返回 4 条基线（含 71 项/211 条测评项口径）

提示长度：risk 9118 → **9538**（最坏角色），距 12000 上限仍有 2462 余量；`CopilotPromptSizeTest` 新增分工清单断言。全量后端 **751 run / 0 failures / 4 skipped**。

## 3. 数据规模验证 ✅（P2「数据规模为测试量级」遗留项）

**做法**：灌入独立数据集 `perf-scale-10k`（项目 64 / 扫描 122，**10,000 条** finding，严重度与状态按真实报告形状分布），实测关键端点（3 轮取中位数）。

| 端点 | 中位耗时 | 返回 |
|---|---|---|
| `/findings/search?page=1&pageSize=20` | **56 ms** | total=10000 |
| `/findings/search?page=250`（第 5000 条，深分页） | **75 ms** | items=20 |
| `/findings/search?pageSize=200`（上限） | **159 ms** | items=200 |
| `/findings/search?keyword=CVE-2024-0042` | **45 ms** | total=1 |
| `/findings/search?severity=critical` | **28 ms** | total=500 |
| `/findings/summary` | **45 ms** | total=10000 / open=9500 |
| `/projects/64/risk-score` | **28 ms** | 100.0 高风险 |
| `/projects/64/risk-score/history` | **9 ms** | 3 条快照 |
| `/compliance/check/122?baseline=dengbao_general` | **201 ms** | 71 个控制项 |

**结论**：1 万条量级下无性能问题（全部 < 350 ms），深分页无劣化（OFFSET 4980 仍 75 ms），合规检查对 1 万条发现的扫描 201 ms。

**两个核查（均非缺陷）**：
- `summary` 的 `info` 桶为 0：种子数据里 info 全部落在 FIXED/FALSE_POSITIVE/WONT_FIX，未关闭口径下正确排除（open=9500 = 500+2000+5000+2000 精确吻合）。
- 合成扫描生成报告 400「最近一次已完成扫描缺少 report.json」：属诚实报错——回归测试数据没有对象存储里的 report.json，报告生成的真实路径已在项目 50/30 验证过（含 PDF 219KB）。

**未覆盖**：上传/仓库扫描的端到端耗时（依赖真实扫描器，本轮未压测）；报告生成的 1 万条耗时（需真实扫描产物）。

## 未完成（外部阻塞）

**Renovate 自动修复**：平台侧全就绪（镜像、策略、CI 模板、按仓库扫描、自动复测）。唯一缺 **新 GitHub PAT**——`.env` 里现有 token dry-run 实测 401。换 token 后一条命令即可验证：
`docker compose --profile renovate -f docker-compose.renovate.yml run --rm renovate --dry-run=lookup`

## 遗留数据

`perf-scale-10k`（项目 64 / 扫描 122 / 10,000 条 finding）仍在库中，用于复现实测与回归。不需要时清理（**需你确认后执行**）：
```sql
DELETE FROM finding   WHERE scan_task_id = (SELECT id FROM scan_task WHERE business_task_id='perf_scale_10k');
DELETE FROM scan_task WHERE business_task_id='perf_scale_10k';
DELETE FROM project   WHERE code='PERF-SCALE-10K';
```
