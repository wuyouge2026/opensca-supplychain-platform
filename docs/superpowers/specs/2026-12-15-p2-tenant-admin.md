# P2：管理面租户化（`管理面无租户维度` 收口）

日期：2026-12-15
范围：`spring-api/`（未改 `web/`、`opensca_scanner/`，未重建/重启容器）

## 1. 模型：谁能管理谁

- **准入**：`AdminGuard.requireAdmin()` 仍是平台级 ADMIN 角色门槛（角色集合含 `ADMIN`，大小写不敏感），保持不变。
- **租户来源**：管理服务的租户一律取自登录会话 `SessionUser.tenantId()`（`TenantContext` 由 `AuthInterceptor` 在认证成功后写入，JWT 的 `tenantId` 来自登录时的 `sys_user.tenant_id`，见 `spring-api/src/main/java/com/opensca/api/auth/AuthService.java:108`、`:149`、`:161`、`:400`）。请求体不能指定租户。
- **用户管理边界**：ADMIN 只能管理**与自己 `tenant_id` 相同**的用户。平台 ADMIN 也不例外：**没有**隐式跨租户超管旁路，也没有定义需要额外授权/审计的超管开关。
- **跨租户语义**：按 id 对别的租户用户做查询、修改、重置口令、停用/启用、分配角色、客户绑定/解绑时，与"用户不存在"返回同一个 `NotFoundException`（全局异常处理为 404），不返回 403，避免泄露该 id 存在。所有列表/查询/更新 SQL 都带 `tenant_id` 谓词或先做租户归属校验。
- **未绑定租户 fail-closed**：当前管理员会话 `tenantId == null` 时，用户管理直接 403（`ForbiddenException`），不允许"缺失即放行"。
- **创建**：新用户 `tenant_id` 只从会话盖章；`UserAdminController.CreateUserRequest` 没有租户字段，请求体里的额外 `tenantId` 属性会被忽略，不会被读取或落库。
- **角色模型**：`sys_role` / `sys_user_role` / `role_permission` / `permission` 仍是平台级（V25 明确租户隔离落在 `sys_user.tenant_id`，角色是平台级，R22）。因此用户管理租户化不改变角色码本身，只把"给谁分配角色"限制在本租户用户内。
- **最后管理员不变式**：按**当前租户**统计启用中的 ADMIN（`FOR UPDATE` 也只锁当前租户的 ADMIN 行），避免别的租户有管理员导致本租户被降到 0 个管理员。
- **客户绑定**：`customer_id` 必须属于当前管理员所在租户（已有 `requireOwnedCustomer`，本次继续用会话租户校验），跨租户绑定 400 拒绝。

## 2. 已修复站点（`spring-api/src/main/java/com/opensca/api/system/UserAdminService.java`）

| 位置 | 原缺口 | 处理 |
| --- | --- | --- |
| `:62` `list()` | `SELECT ... FROM sys_user ORDER BY id ASC`，无租户过滤 | 查询加 `WHERE tenant_id = ?`，参数取自会话；列表只返回本租户用户 |
| `:79` `userRowMapper()` | 列表与按 id 查询各自映射，易漂移 | 抽出共用 RowMapper，供 `list()` 与 `getById()` 使用 |
| `:160` / `:174` / `:189` 三个 `create(...)` 重载 | 已从会话取租户，但未绑定租户时用 `IllegalArgumentException` | 统一通过 `requireTenantId(actor)`（`ForbiddenException` 403）；插入时继续写入会话租户，绝不读请求体租户 |
| `:356-357` `update(...)` 的 UPDATE | `UPDATE sys_user SET ... WHERE id = ?`，无租户谓词 | 改为 `WHERE id = ? AND tenant_id = ?`，参数追加当前租户；进入 UPDATE 前已由 `getById(id)` 做租户归属校验（跨租户 404） |
| `:310` 客户绑定入口 | 绑定前校验客户租户，但管理员未绑定租户分支较弱 | 复用统一 `requireTenantId`，租户为 null 直接 403；`requireOwnedCustomer` 保持 `customer_id + tenant_id` 双条件校验 |
| `:377` `saveRoles(long, Set)` 公开入口 | 直接删/插 `sys_user_role`，未校验目标用户归属 | 先 `getById(userId)`（租户过滤，跨租户 404），再写关联表；角色关联写入仍复用内部 `saveRolesInternal` |
| `:383` `saveRolesInternal` | 原 `saveRoles` 主体 | 私有化，仅由已校验归属的 `create` / `update` / `saveRoles` 调用 |
| `:404-410` `getById()` | 复用无租户 `list()` 后内存过滤；跨租户存在性可被绕过 | 改为直接 `WHERE id = ? AND tenant_id = ?` 查询；查不到（不存在或跨租户）统一抛 `NotFoundException("用户不存在: " + id)` |
| `:419` `requireTenantId()` | 缺失租户时的统一处理 | 新增 fail-closed 校验：会话缺失或 `tenantId == null` 抛 `ForbiddenException` |
| `:443-449` `countOtherEnabledAdmins(id, tenantId)` | 统计全平台启用 ADMIN，跨租户互相"垫背" | SQL 增加 `AND u.tenant_id = ?`，参数传当前租户；锁行范围也限定在本租户 |
| `:121` `readRolesByUser()` | 读全量 `sys_user_role`（未按租户） | 保持原样：仅用于给已按租户过滤的用户补 `roles` 展示，角色本身是平台级（R22），响应不会带出别租户用户；降低无关表结构改动 |

`UserAdminController`（`spring-api/src/main/java/com/opensca/api/system/UserAdminController.java:36`、`:42`、`:59`）的 DTO `CreateUserRequest` / `UpdateUserRequest`（`:80`、`:97`）没有租户字段，无需改动；创建/更新的审计仍由控制器写入。

## 3. 其余管理面审计结果（逐站点）

| 站点 | 位置 | 结论 / 处理 |
| --- | --- | --- |
| 客户管理 | `spring-api/src/main/java/com/opensca/api/customer/CustomerService.java:62`、`:96`、`:114`、`:178`、`:203`、`:227`，所有 list/get/create/update/delete/linkSoftware 均走 `TenantScope.requireTenantId()`；`requireCustomer` 在 `:242`；`CustomerScope` 在 `spring-api/src/main/java/com/opensca/api/customer/CustomerScope.java:39` | **已具备租户隔离**，未改。update/delete 虽然后续 SQL 按 id 写，但之前 `requireCustomer(tenantId, id)` 已做归属校验（跨租户 404）。 |
| 角色/权限矩阵 | `PermissionController`（`/api/system/permissions`，`:39`、`:64-72`、`:88-93`）只做 `AdminGuard.requireAdmin()`；`PermissionAdminService`（`:44-51`、`:71-102`）读写全局 `role_permission`；`PermissionService`（`:28-51`、`:67-129`）读全局矩阵 | **未改，列为残留风险**：`role_permission` / `permission` 无 `tenant_id`（`V23__role_permission.sql:28-35`），按 R22 是平台级配置。任何 ADMIN 可改全平台角色授权；要租户化需要引入两级角色/租户级授权表，属于模型变更。 |
| 审计日志 | `AuditService.listAudits`（`spring-api/src/main/java/com/opensca/api/audit/AuditService.java:128-146`）查询 `audit_log` 无租户条件；`AuditService.record`（`:156-161`）写库无租户；表结构 `V1__init_core_schema.sql:170-180` 无 `tenant_id`；入口 `AuditController`（`:20-34`）仅 ADMIN | **未改，列为残留风险**：修复需给 `audit_log` 加 `tenant_id` 迁移（含回滚脚本）及读写链路透传租户，影响面大且超出本次用户管理收口；当前任一 ADMIN 仍可读全平台审计、改审计总开关。 |
| 系统配置 | `SystemSettingsService.read/update`（`spring-api/src/main/java/com/opensca/api/system/SystemSettingsService.java:56`、`:68`）读写全局 `system_setting`，仅 ADMIN | **未改，列为残留风险**：全局 KV 配置（token 时长、审计开关）没有租户维度；任一 ADMIN 可改全平台配置。 |
| 其他 `/api/system/*` 平台工具 | `ModelAdminController`（`/api/system/models`）、`RuleHubController`（`/api/system/rulehub`）、`IntelCollectController`（`/api/system/intel`）、`AiConfigController`（`/api/system`）、`LibpackController`（`/api/system`）、`CopilotKnowledgeController`（`/api/system/copilot-knowledge`）均为 `AdminGuard` + 平台级资源，无租户实体 | **未改，列为平台级残留**：这些是扫描/模型/规则/知识库平台工具，不对应某个租户的业务数据；未定义平台超管与租户管理员两级角色前，无法只按租户收口。 |
| 租户 / 工作区接口 | 仓库不存在 `TenantController` / `WorkspaceController`；`AuthInterceptor` 的 `ADMIN_ENDPOINTS` 仍声明 `/api/tenants`、`/api/workspaces`、`/api/users`（`spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java:44-49`），它们当前没有对应控制器 | **仅报告，未新增 API**：没有测试/规格要求租户 CRUD；不发明管理接口。注意实际用户接口是 `/api/system/users`（`UserAdminController:24`），前缀表未列它，但服务层 `AdminGuard.requireAdmin()` 仍兜底；建议后续把失效路径与真实路径对齐（未在本次改动）。 |
| 认证与当前用户 | `AuthService.login` 从 `sys_user.tenant_id` 读租户写入 JWT（`:108`、`:149`、`:161`）；`SessionUser` 携带 `tenantId`（`:346`、`:354`、`:400`） | 无管理面漏洞；`/auth/me` 返回的租户来自登录用户本身，不接受客户端指定。 |
| 客户门户读用户绑定 | `PortalService:194` 查询 `customer_id FROM sys_user WHERE id = ? AND tenant_id = ?` | 已有租户条件，未改。 |
| 启动数据初始化 | `DataInitializer:93-104` 仅为未绑定租户用户回填默认租户，非请求路径 | 未改。 |

## 4. 测试变更

新增 `spring-api/src/test/java/com/opensca/api/system/UserAdminTenantIsolationTest.java`（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文，9 个用例）：

- 列表只返回当前租户用户（并断言 `WHERE tenant_id = ?`）；
- 管理员未绑定租户时列表 403 且不查询；
- 跨租户重置口令、停用、角色分配、`saveRoles` 均按 404 处理且不写 `sys_user` / `sys_user_role`；
- 跨租户客户绑定被 400 拒绝且不写 `sys_user`；
- 创建用户的 `tenant_id` 取自会话；
- 最后启用管理员按当前租户统计（断言 SQL 含 `u.tenant_id = ?`）。

现有测试仅更新"旧契约"的桩/断言（行为断言语义不变）：

- `UserAdminServiceTest.java`：`stubUserRow` / `stubLockedAdmins` 适配按租户过滤后的新查询参数（list 传 tenantId，getById 传 id+tenantId）；SQL 捕获改为带租户参数的查询；更新语句断言追加 `tenantId=7` 参数。
- `UserAdminCustomerBindingTest.java`：`stubUserList` 适配带租户参数的查询；期望的 UPDATE 参数追加租户 `7L`。
- `UserAdminCustomerUnbindTest.java`：同上，适配带租户参数的查询与 UPDATE 的租户参数。

未改任何业务行为断言，也未删除既有测试。

## 5. 验证结果

```
$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'
$env:TEMP=$env:TMP
mvn -B -ntp test
```

结果：**869 run / 0 failures / 4 skipped**（baseline 860 + 新增 9；其中 4 skipped 为既有 Testcontainers 依赖用例）。新增测试在修复前 7 个失败、修复后 9/9 通过。

## 6. 残留风险

1. **单级 ADMIN 仍是平台角色**：用户管理已按租户收口且无跨租户绕过；但角色/权限矩阵、审计读取与开关、系统配置、模型/规则等平台工具仍由任一 ADMIN 全局操作。一旦给第二个租户分配 ADMIN，该管理员可以操作这些全平台资源——需要后续引入"平台超管 vs 租户管理员"两级角色或为这些管理面补租户维度。
2. **`audit_log` / `role_permission` / `system_setting` 无 `tenant_id`**：跨租户审计可见性、全局 RBAC、全局配置当前无法按租户隔离；修复需要带回滚脚本的迁移与两级授权模型。
3. **租户开通/工作区管理仍缺 API**：第二租户及租户管理员只能通过 SQL/运维脚本创建；`AuthInterceptor` 中 `/api/tenants`、`/api/workspaces`、`/api/users` 前缀保护的是不存在的路径（实际 `/api/system/users` 靠服务层 AdminGuard）。
4. **令牌内租户/角色为登录时快照**：用户被移租户、停用或改角色后，旧 JWT 在过期前仍携带旧 `tenantId`/角色（既有行为，非本次引入）；管理面变更的即时生效依赖后续令牌吊销/回查。
5. **测试为纯 Mockito 单测**：跨租户 404 与 SQL 谓词通过桩模拟数据库谓词验证；未跑真实 MySQL 集成测试（基线中 Testcontainers 用例因无 Docker 跳过），真实 SQL 行为需在联调环境复核。
