# 统一项目风险评分模型（实施记录）

日期：2026-12-15
来源：`2026-12-15-gap-analysis.md` §2.4「整体安全评分聚合」

## 问题

评分分散在多个口径且方向不一致：
- 扫描 `Report.overall_score` 0-100，越高越危险；资产 `computeScore` 越高越差；供应商评分越高越差
- 检查表 `checklist_assessment_summary.score_rate` 是得分率（越高越好）
- 仪表盘 `overall_avg_score` 只是扫描平均分

没有一个「一个项目 = 一个总分 + 等级 + 分解」的统一模型。

## 实现

新包 `com.opensca.api.score`：
- `ProjectRiskScoreController`：`GET /api/projects/{projectId}/risk-score`（租户作用域，跨租户/不存在 → 404）
- `ProjectRiskScoreService`（计算）+ `ProjectRiskScoreDto`（结构）

### 公式（所有分数均为 0-100，越高越危险）

| 维度 | 计算 |
|---|---|
| 技术（technical） | 未关闭 findings（status 不在 FIXED / FALSE_POSITIVE / WONT_FIX；含 NULL/未知按未关闭 fail-closed）按严重度加权求和后封顶 100：critical=25 / high=10 / medium=3 / low=1（未知严重度按 low 计，不忽略）；同时返回各严重度计数、已解决数、总数 |
| 管理（management） | 取该项目最新的**项目级**检查表评估 summary（`checklist_assessment.project_id = projectId`，客户级评估不混入）；`management = clamp(100 - score_rate, 0, 100)`；返回 scoreRate、assessmentId、conclusion、computedAt |
| 统一（score） | 两维度都有 → `0.6 * technical + 0.4 * management`；只有其一 → 直接采用该维度（不拿 0 补齐另一维）；都没有 → `score=null`、`basis=NONE` |
| 等级（level） | ≤20 低风险 / ≤40 中低风险 / ≤60 中风险 / ≤80 较高风险 / >80 高风险；无依据时为 null |

### 响应结构

`{ projectId, score, level, basis, weights:{technical:0.6,management:0.4}, technical:{score, counts:{critical,high,medium,low}, resolved, total}, management:{score|null, scoreRate|null, assessmentId|null, conclusion|null, computedAt|null}, generatedAt }`

## 前端

- `web/src/api/score.js`（独立模块，未改 `client.js`）：`fetchProjectRiskScore(projectId)`
- `web/src/pages/ProjectDetail.jsx`：顶部新增风险评分卡 —— 统一分、等级 chip、依据（basics 标签）、技术维度严重度计数、管理维度 scoreRate/conclusion；加载中 / 错误 / 无数据（basis NONE）各有状态；评分失败不影响项目页其余内容

## 测试

- 后端：`ProjectRiskScoreServiceTest` 12 个用例（单维、双维、加权、封顶、已解决排除、大小写不敏感、租户校验 NotFound 等）→ 全量 **652 run / 0 failures / 4 skipped**
- 前端：`web/src/test/ProjectRiskScore.test.jsx` 4 个用例 → 全量 **487 passed / 63 files**，typecheck/eslint/build 全绿

## 已知边界

- 管理维度只取项目级评估；如需把客户级评估纳入需另行约定权重
- 评分是即时计算（不落库、不缓存），每次请求读 finding 聚合 + 最新 summary
- 权重与阈值是产品常量（技术 0.6 / 管理 0.4；20/40/60/80 阈值），不是国标规定，后续可按管理层级调整
