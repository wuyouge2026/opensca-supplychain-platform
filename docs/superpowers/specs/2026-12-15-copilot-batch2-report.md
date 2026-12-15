# Copilot 写动作批次②（生成报告 / 发起扫描 / 取消扫描）实施报告

日期：2026-12-15 ｜ 范围：仅 `spring-api/`（后端） ｜ 基线：批次①（commit `73998886`）

## 1. 新增动作与权限码

| 动作 id | 中文名 | 权限码 | 归属角色 | 风险级 | 路由 |
|---|---|---|---|---|---|
| `report.generate` | 生成报告 | `report:export`（V30 新增） | `report` | LOW | `reportType=composite`（或给了 `assessmentId`）→ 综合报告；否则标准报告 |
| `scan.create.repo` | 发起仓库扫描 | `scan:create`（复用 V23） | `scan` | MEDIUM | 仅按仓库变体；**上传扫描不可提案**（聊天上下文没有文件上传） |
| `scan.cancel` | 取消扫描 | `scan:cancel`（复用 V23） | `scan` | MEDIUM | 仅 QUEUED/RUNNING（CANCEL 也放行的底层口径不变）；终态 → 可读失败 |

- 全部沿用既有 propose → pending 卡片 → confirm 执行 → 审计 `source: "copilot"` 流水线；参数 schema 与 `argsSchema` 文本的一致性由 `CopilotActionRegistryTest` 钉住。
- 上传扫描未注册 `scan.create` 动作 id（注册表 find 返回 null，天然拒绝）。

## 2. V30 迁移（`V30__report_export_permission.sql` + rollback）

- `INSERT IGNORE INTO permission` 插入 `('report:export', '报告导出', 'report', ...)`。
- 授权沿用 V23 的 SELECT 口径（`SELECT 'ADMIN'/'USER', 'report:export', 'migration' FROM permission WHERE code = 'report:export'`，UNION ALL），幂等可重跑。
- 头注释写明理由：Copilot 动作权限码必须能在 `permission` 表校验（`PermissionGuard.allows` fail-closed，不在表里的码除 ADMIN 外全员 403）。
- rollback：先删 `role_permission` 授权行，再删 `permission` 权限点（外键顺序）。
- `V30ReportExportPermissionMigrationTest` 断言上述全部内容，并守住跨文件契约：**注册表里每个动作的权限码必须能在 V23/V30 文本中找到**。

## 3. 确认路径执行细节

判权变化：`CopilotController#confirmAction/cancelAction/pendingActions` 由静态 `@RequirePermission("finding:review")` 改为 `@NoPermissionRequired`（同一端点按 `action_id` 分发到不同权限码，注解表达不了「按动作变」），逐动作判权移入 `CopilotActionService.confirm`——`PermissionGuard.allows(actor.roles(), action.permission(), grantedTo(roles))`，与拦截器完全同口径（ADMIN 恒定放行、角色集合取并集）。`PermissionAnnotationCoverageTest` 与 `CopilotActionEndpointTest` 同步更新并写明理由。

各动作 confirm 分派（执行的都是冻结快照）：

- `report.generate`：standard → `ReportGenerationService.generate(projectId, formats)`（`failures` 部分失败原样透出，不视为整体失败）；composite → `ReportCompositeService.generate(projectId, assessmentId, Map.of())`。冻结参数自检：projectId/formats/assessmentId 缺失 → `StateConflictException`（fail-closed）。
- `scan.create.repo`：组装 `CreateRepoScanRequest`（formats 列表拼 CSV；全开 ScanFlags 与上传扫描缺省一致；scanScope=all 即 G-17 口径）→ `ScanService.createRepoTask`；**配额 429 与租户 403 原样透出**（`ResponseStatusException` 不包装）；结果 `results[0]` 回显 `scanTaskId/businessTaskId/status`。
- `scan.cancel`：`ScanService.cancelTask(scanTaskId)`；底层终态 `StateConflictException` 重包为「扫描任务 #id 已结束，无法取消（…）；该提案已无意义，可点『取消』撤回」——409 + 人话，不是 500。
- 所有动作成功后统一：`MARK_EXECUTED`（PENDING 条件回写）→ 审计 `COPILOT_ACTION_EXECUTE`（detail：`source=copilot`、`proposalId`、`actionId`、各动作目标字段、`targetCount`）→ 会话历史补「已执行：…」（批次②动作直接复用冻结 summary）。

propose 侧新增可读拒绝：formats 白名单（html/json/pdf，接受数组/CSV 字符串，大小写不敏感）、缺 repoUrl、缺 scanTaskId、综合报告无评估作业（自动解析项目最新作业，一个都没有才拒绝）；`scan.cancel` 的租户校验就是 `getTask` 的租户过滤（他人的任务 404）。确认卡片新字段 `summary`（人话摘要，pending 列表同步带上）。

## 4. 提示词与长度决策

- 三个动作按角色清单现算注入 `scan` / `report` 角色的动作协议与结构化 tools（`CopilotService` 无需改动，`proposalAnswer` 增加 summary 分支）。
- `CopilotPromptSizeTest` 从「单角色 <9000」改为三角色（remediation/scan/report）各测，上限提到 **12000**，理由写在测试注释里：动作清单随动作数线性增长，收紧描述省不出量级（参数说明是模型正确填参的唯一来源）；scanner 单条硬上限 20000，12000 ≈ 60% 仍给历史/回灌留 8000 余量。实测：remediation **8834**、report **8939**、scan **9091**（新最坏情况）。

## 5. 测试

新增/更新（纯 JUnit5 + Mockito + AssertJ，无 Spring 上下文）：

- `CopilotActionServiceBatch2Test`（21）：三个动作的 propose 冻结/可读拒绝/权限前置 + confirm 分派/审计/429 透出/终态可读失败/按动作判权/pending summary。
- `CopilotActionRegistryTest`（11）：动作清单扩到 5、权限码、角色收敛、formats 白名单、schema 一致性。
- `V30ReportExportPermissionMigrationTest`（5）。
- `CopilotActionEndpointTest` / `PermissionAnnotationCoverageTest` / `CopilotPromptSizeTest` / 既有 Propose/Confirm 构造器同步更新。

**全量 `mvn -B -ntp test`：725 run / 0 failures / 4 skipped，BUILD SUCCESS**（基线 695/0/4，+30）。

## 6. 关注点

1. **V30 需随代码一起执行**（用户自行部署/重启）：未跑迁移时 USER 提案 report.generate 会得到「没有 report:export 权限」的可读拒绝（fail-closed 正确降级），ADMIN 不受影响。
2. 确认/取消/列表端点静态豁免 + 服务内逐动作判权是行为等价替换（finding.review 用户路径不变），但 `pendingActions` 对无任何动作权限的用户现在返回空列表而非 403——列表只含本人提案，越权边界在确认执行。
3. 标准报告摘要不含扫描任务 id：propose 阶段不预查最近扫描（避免多一条只为文案服务的查询），执行结果里回显 `scanTaskId`；spec 示例中的「#99」仅在 id 已知时可见。
4. 仓库扫描 confirm 侧 `preview` 透传、`enableAi=false`、引擎全开；如需让 Copilot 暴露 AI/引擎开关，属后续批次。
5. 综合报告沿用 `ReportCompositeService` 的「作业必选、纯技术降级暂不支持」口径；自动解析取的是项目最新作业（`list(projectId)` 首行，id 倒序）。
6. 前端（web/）未动：卡片如需渲染 `summary` 字段属批次②前端工作。
