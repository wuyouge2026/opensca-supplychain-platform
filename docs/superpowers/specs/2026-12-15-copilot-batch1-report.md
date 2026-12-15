# Copilot 批次 ①（安全作业只读查询工具）实施报告

- 日期：2026-12-15
- 范围：`spring-api/`（仅后端；未触碰 `web/`、`opensca_scanner/`）
- 基线：676 run / 0 failures / 4 skipped → 实测：**695 run / 0 failures / 4 skipped**（+19）

## 1. 新增工具（9 个，全部只读）

| 工具 | 参数 | 复用服务 / 取数路径 | 截断与说明 |
| --- | --- | --- | --- |
| `compliance.baselines` | 无参数 | `ScannerBusinessClient.getList("/compliance/baselines")`（与 ComplianceController 同路径） | MAX_ROWS=20 封顶；上游 4xx/5xx 经 execute 统一转可读失败 |
| `compliance.controls` | `baseline`（可选，默认 `dengbao_general`）、`limit`（默认 20，**上限 71**） | `getList("/compliance/controls?baseline=…")`，`UriUtils.encodeQueryParam` 编码 | 条数夹取 1~71；原样透传控制项（形状由扫描服务定义）；返回附 note：约 61 条无扫描器映射，「未覆盖」属预期设计。别名（dbll→dbll_v2）与未知基线 400 由上游既有口径处理，工具只透传 |
| `compliance.check` | `scanTaskId`（必填）、`baseline`（可选） | `ComplianceService.findingsPayloadForTenant(scanTaskId)`（租户校验 + 读持久化 finding，历史扫描可用）→ `postMap("/compliance/check-findings", payload)`，与 ComplianceController.check 逐字同路径 | 跨租户/不存在任务 → 服务层 NotFoundException → ok=false 可读且不调 scanner；结果超长由 clamp 截断 |
| `risk.score` | `projectId`（必填） | `ProjectRiskScoreService.getProjectRiskScore(projectId)`（租户校验在服务层，跨租户 NotFound） | 展开 score/level/basis + technical{score,counts,resolved,total} + management{score,scoreRate,assessmentId,conclusion} |
| `risk.scoreHistory` | `projectId`（必填）、`limit`（默认 10，上限 200） | `ProjectRiskScoreService.getProjectRiskScoreHistory(projectId, limit)`（V29 快照） | 工具缺省 10（不用服务默认 30，省 token）；上限与 `MAX_HISTORY_LIMIT=200` 对齐；空态给 hint |
| `sbom.list` | `projectId`（可选）、`limit`（默认 10，上限 20） | `SbomService.listSboms(projectId, null, null)`（tenant/customer 范围在服务层） | 行内只留短字段（id/format/components/level/createdAt 等） |
| `evidence.list` | `projectId`（可选）、`limit`（默认 10，上限 20） | `EvidenceService.summary()`（租户过滤 + 按项目汇总）；projectId 为工具侧过滤 | 每项目行 = 计数 + latestAt + reports/sboms 各取前 3 条样例（去掉 objectKey 长字段）；别人的 projectId 自然为空 → 空态 hint |
| `remediation.list` | `projectId`（可选）、`status`（可选 DRAFT/APPROVED/REJECTED/SUPERSEDED）、`limit`（默认 10，上限 20） | `RemediationDraftService.listDrafts(status, limit)`（tenant+user 圈定、状态校验、功能开关校验都在服务层） | projectId 为工具侧附加过滤；非法 status / 功能关闭 → 异常转可读失败 |
| `findings.byAsset` | `assetId` **或** `projectId`+`componentName`（二选一，实现侧校验） | `FindingService.listFindings(null,null,null,null,null, assetId)`（V26 资产过滤）或 `listFindings(projectId,null,null)` + 组件名大小写不敏感包含匹配 | 行数 MAX_ROWS 封顶；空态 hint 说明「发现可能未关联资产（文件/配置级）」 |

**升级 2 个既有工具：**

- `assets.list`：新增 `projectId`（可选）过滤；行内 `assetId` 原本已返回，desc/提示词明确「可接 findings.byAsset」。
- （无第二个既有工具升级点；`assets.list` 的 assetId 暴露 + 项目过滤即任务要求的两项中的一项，另一项 `findings.byAsset` 为新增。）

## 2. 租户隔离与截断规则

- 与既有 12 个工具同一口径：**不在工具层做任何绕过服务层的查询**。每条数据通路都复用带租户过滤的服务方法（`TenantScope`/`CustomerScope` 在服务层），越权资源一律按不存在收敛为 ok=false 可读错误。
- 截断：条数上限复用 `MAX_ROWS=20`（baselines/controls/history 等有专属上限 71/200），序列化长度复用 `clamp()`（`MAX_CHARS=4000`，超限返回 `truncated=true` + 收敛提示）。
- `findings.byAsset` 的 schema `required=[]`（assetId 与 projectId+componentName 二选一，OpenAI required 无法表达「或」，改为实现侧校验 + desc 写明）；args 文本因此不标「必填」，与 `参数schema的required与args文本的必填标注一致` 契约测试兼容。

## 3. 智能体接线（CopilotAgents）

工具白名单按角色收敛（执行侧 `allows()` 校验 + 提示词渲染同一个判断），本批次把新工具接入最相关角色：

| 角色 | 新增工具 |
| --- | --- |
| risk | `risk.score`、`risk.scoreHistory` |
| compliance | `compliance.baselines`、`compliance.controls`、`compliance.check` |
| asset | `findings.byAsset`、`sbom.list` |
| dependency | `findings.byAsset` |
| tracking | `remediation.list` |
| report | `evidence.list` |

`remediation`/`license`/`scan`/`supplier` 角色不变（避免 `CopilotPromptSizeTest` 钉住的 remediation 提示词继续膨胀）。

## 4. 知识库文档（ai/copilot-knowledge.md）

**未修改。** 该文档没有「工具清单」小节——工具口径由 `CopilotTools.DEFINITIONS` 的 desc/args 渲染进系统提示（`CopilotService.toolProtocol`），是唯一真相；知识库正文（max 12000 字符）计入所有角色的系统提示，加一节工具清单会把最紧的 `CopilotPromptSizeTest`（remediation 提示词 < 9000，实测 8834）推向越界。新工具的使用时机全部写在 DEFINITIONS 的中文 desc 里（如「回答『这个项目风险多大』用本工具」「baseline 取值先从 compliance.baselines 确认」）。批次 ②③ 如需知识库联动，建议只改 desc/args 文本。

## 5. 测试

纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文。改动：

- `CopilotToolsTest`（12 → 53 个用例）：
  - `toolNamesMatchDefinitions` 更新为 21 个工具；
  - `dispatcherRoutesAllNewTools`：9 个新工具全部被 dispatcher 路由（非「未知工具」、失败回写工具名）；
  - compliance：缺省基线 `dengbao_general` + 条数封顶 71 + note；显式基线透传（含 `dbll` 别名）；check 透传 baseline 进请求体 / 空白基线不写入 / 跨租户 404 可读且不调 scanner / 结果超长 `truncated=true`；
  - risk：score 展开 + 跨租户 NotFound 可读；history 缺省 10、上限 200、快照行；
  - sbom/evidence/remediation：截断、按项目过滤、跨租户空态、状态透传；
  - findings.byAsset：assetId 走 V26 过滤（verify 六参重载）、projectId+componentName 兜底、缺入参拒绝；
  - assets.list：projectId 过滤 + assetId 暴露；
  - 契约测试扩展：args 文本标「无参数」的工具 schema 必须无属性（`compliance.baselines`）；
  - `openAiTools可按许可过滤`：findings.* 2 → 3（含 findings_byAsset）。
- `CopilotAgentsTest`：角色工具面 containsExactly 更新（asset/tracking/dependency/report + 新增 risk/compliance 断言）。
- `CapabilityCenterControllerTest`：能力中心 copilotTools 总数 12 → 21（该清单从 `DEFINITIONS` 派生，属预期联动）。

```
mvn -B -ntp test
[WARNING] Tests run: 695, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS
```

（基线 676 + 新增 19 = 695；4 skipped 与基线一致，均为 AssetServiceTenantIsolation/Libpack 的原有跳过。）

## 6. 关切（concerns）

1. **`CopilotPromptSizeTest` 余量很小**：remediation 角色系统提示实测 8834，上限 9000，余 ~166 字符。批次 ②③ 若给 remediation 角色加工具或加提示词文本，很可能先撞这条断言——届时要么精简既有文案，要么与 lead 确认放宽（scanner 硬上限 20000 远未到）。
2. **compliance.baselines 的基线数量以扫描服务为准**：任务描述说 4 条基线，工具不做数量断言（扫描服务是唯一真相）；控制项 71 上限与 61 条无映射口径同样取自任务说明，若扫描服务口径变化需同步。
3. **compliance.check 是同步上游调用**：`/compliance/check-findings` 走 ScannerBusinessClient，上游慢/不可用时该轮工具调用整体失败（可读错误），没有做超时熔断——与 ComplianceController 用户路径行为一致，未引入新风险。
4. **remediation.list 只见本人草稿**：`listDrafts` 按 tenant+user 圈定，助手只能读到当前用户自己的草稿（服务层设计如此）；跨用户问「整改草稿」时会被空结果误导，hint 已说明「草稿仅创建者本人可见」。
5. **capability center 数字 21 已联动**，前端如有硬编码 12 需要批次 ②③ 一并处理（本次未动 `web/`）。
6. **未实现任何写操作**：全部为查询路径，`CopilotActionRegistry` 未触碰。
