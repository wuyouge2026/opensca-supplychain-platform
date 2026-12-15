# Copilot 写动作批次③（建档与修复建议草稿）实施报告

日期：2026-12-15 ｜ 范围：仅 `spring-api/`（后端，未动 `web/` 与 `opensca_scanner/`） ｜ 基线：批次②（commit `a40ad5c6`，V30）

## 1. 新增动作与权限码（零新迁移）

| 动作 id | 中文名 | 权限码 | 归属角色 | 风险级 | 说明 |
|---|---|---|---|---|---|
| `customer.create` | 创建客户 | `project:edit`（复用 V23，**映射决策见下**） | `risk`（默认助手） | LOW | 参数：`name`（必填）、`code`（可选，缺省自动生成）、`description`（可选）。提案摘要：将创建客户「X」 |
| `project.create` | 创建项目 | `project:edit`（复用 V23） | `risk`（默认助手） | LOW | 参数：`name`（必填）、`customerId`/`customerKeyword`（二选一，均可不填=暂不挂客户）、`code`（可选）。服务端解析客户 id 并冻结 |
| `remediation.generate` | 生成修复建议草稿 | `remediation:draft`（复用 V23） | `remediation` | LOW | 参数：`findingId`（必填）。确认后走 `RemediationDraftService.createDraft`，结果回显 `draftId` + `draftStatus` |
| `asset.create` | 创建资产 | `asset:edit`（复用 V23） | `asset` | LOW | 参数：`projectId`/`projectKeyword`（二选一）、`name`（必填）、`version`（可选） |

**客户创建复用 `project:edit` 的映射决策（已写入 `CopilotActionRegistry` 的 javadoc）**：权限表（V23）没有 `customer:edit` 码；客户与项目同属「建档」语义域（客户是被评估单位、项目是其下软件），把「能建项目」扩大到「能建客户」在同一职责面内，可接受——因此不为一个动作新增 V31 迁移。三个权限码在 V23 中均已授给 ADMIN 与 USER，`PermissionAnnotationCoverageTest` 的「注册表权限码必须能在 V23/V30 文本找到」契约自然通过。

全部沿用既有 提案 → pending 卡片 → 确认执行 → 审计 `source: "copilot"` 流水线；schema 与 `argsSchema` 一致性、动作清单规模（9 个）、wire 名映射均已更新进 `CopilotActionRegistryTest`。

## 2. 资产创建路径调查结果

`AssetService` **存在手动建档入口**：`createAsset(AssetController.UpsertAssetRequest)`（`POST /api/assets`，`@RequirePermission("asset:edit")`，`@NotBlank name`，`assertProjectInTenant` 做项目租户校验）。因此批次③**照实接入** `asset.create`（没有发明新路径）：确认时组装 `UpsertAssetRequest(projectId, name, version, "", "", "")`，`ecosystem/purl/license` 不在聊天参数面内、留空由资产详情页补录。扫描同步（`syncComponentsFromScan`）只补齐空白字段、不覆盖人工维护的非空字段，手动建档与扫描合并不冲突。

## 3. 确认路径执行细节

各动作 confirm 分派（执行的都是冻结快照，任何动作不在确认时重新解析模型参数）：

- `customer.create`：`CustomerService.create(CreatePayload)`（租户归属由其内部 `TenantScope` 保证）；冻结自检 name 缺失 → `StateConflictException`（fail-closed）；`code=""` 传 null 走底层自动生成（不在服务层发明第二份编号规则）。
- `project.create`：`ProjectService.createProject(CreateProjectRequest)`；`customerId` 来自提案时解析并冻结的 id。若提案后客户被删，`requireOwnedCustomer` 拒绝（提案保持 PENDING 可重试）。
- `remediation.generate`：`RemediationDraftService.createDraft(findingId)`。**底层 503（AI 未配置）/ 429（限流）/ 502（上游失败）原样透出**（批次②配额 429 的同一口径：那是带人话的业务结果，包装成 500 反而丢语义）；抛错时提案保持 PENDING。结果回显 `draftId/draftStatus`（DRAFT，需人工审核）。
- `asset.create`：`AssetService.createAsset`；结果回显 `assetId/projectId/name/version`。
- 全部成功后统一 `MARK_EXECUTED` → 审计 `COPILOT_ACTION_EXECUTE`（`source=copilot`）→ 会话历史补「已执行：…」（批次③动作复用冻结 summary；`isBatch2Action` 泛化为 `hasFrozenSummary`）。

propose 侧新增的可读拒绝（全部在落库前）：

- 客户/项目/资产缺名称；缺 `findingId`；缺 `projectId`（或关键字解析不出）。
- `project.create` 客户解析：显式 `customerId` 经 `CustomerService.get`（SQL 按租户收窄，**跨租户/不存在统一 404**）；`customerKeyword` 在租户内清单上按名称包含匹配——**命中多个拒绝**（列出前 5 个带 id，写操作不按模糊匹配随便挑归属），命中 0 个拒绝；两者都没给则项目暂不挂客户（合法）。
- `remediation.generate` 提案阶段预检 `RemediationDraftService.status()`：功能关闭 / LLM 未配置各给一句「怎么修」的人话（与批次②仓库扫描配额提示同一思路——确认后大概率失败的失败模式必须让用户确认前看到）；确认时仍以底层为准。
- `asset.create` 显式 `projectId` 也先 `getProject` 做租户校验（否则用户拿到点下去必然 403 的卡片——与 propose 权限前置是同一条原则）。

## 4. 提示词与长度状态

- 四个动作按角色清单现算注入 `risk` / `remediation` / `asset` 的动作协议与结构化 tools——`CopilotService` 无需改动（批次②已把动作清单改为注册表现算投影）。
- `CopilotPromptSizeTest` 的最坏情况角色从三个扩到五个（remediation/scan/report/**risk/asset**），上限**保持 12000 不变**。实测：risk **9118**（新最坏）、remediation **9117**、scan **9091**、asset **9032**、report **8939**——距上限约 **2900 字符余量**，未再提额（按 brief 要求，若逼近应收紧描述；本次无需）。

## 5. 测试

新增/更新（纯 JUnit5 + Mockito + AssertJ，无 Spring 上下文）：

- `CopilotActionServiceBatch3Test`（**新增 23**）：四个动作的 propose 冻结/可读拒绝（含客户名歧义、跨租户 customerId、AI 不可用两级拒绝）+ confirm 分派/审计 `source=copilot`/503 透出/按动作判权/pending summary。
- `CopilotActionRegistryTest`（13）：清单扩到 9、批次③权限码（含 customer.create↔project:edit 映射断言）、角色收敛、schema 一致性、wire 名。
- `CopilotServiceActionTest`：risk 现已拥有建档动作 → 「无权角色不注入协议」改为「协议注入但 finding.review 不在 risk 清单」（拒绝路径本身断言不变）。
- `CopilotPromptSizeTest`：五角色循环 + cap 注释补批次③实测值。
- 既有 `CopilotActionServiceProposeTest` / `ConfirmTest` / `Batch2Test` 构造器同步新增三个依赖 mock（CustomerService / AssetService / RemediationDraftService）。

**全量 `mvn -B -ntp test`：750 run / 0 failures / 4 skipped，BUILD SUCCESS**（基线 725/0/4，+25）。

## 6. 关注点

1. **无需迁移**：三个权限码均已在 V23 存在且授给 ADMIN/USER；用户部署时只发代码即可，无 DB 变更。
2. `customer.create` / `project.create` 只给 `risk`（默认助手）：建档是评估全流程第一步，最可能发生在默认会话；如需让 `supplier` 等专题助手提案，改注册表角色集合一行即可。
3. 客户名匹配按「名称包含、大小写不敏感」：不是精确匹配，命中多个即拒绝；未提供按编号搜索（`customerKeyword` 目前只匹配 name）——需要时属后续迭代。
4. `remediation.generate` 的 429（每分钟限流）也会原样透出：确认卡片会显示限流文案，提案保持 PENDING 可稍后重试；提案阶段预检只看配置可用性，不看限流窗口（避免预检本身消耗额度）。
5. `asset.create` 冻结的是解析后的 `projectId`；显式 id 在提案时做租户校验（404），确认时 `assertProjectInTenant` 兜底（403），双层一致。
6. 草稿生成成功后旧 DRAFT 草稿被标 SUPERSEDED 是 `RemediationDraftService` 既有口径，未改动；APPROVED/REJECTED 的不动。
7. 前端（web/）未动：确认卡片渲染 `summary` 字段已由批次②支持，批次③动作自动复用。
