# C5：标准 RBAC 迁移——身份源从 `sys_user.role` 迁到 `sys_user_role`

状态：**方案已批准（完整多角色 + 保留旧字段降级为展示）**，待实施
日期：2026-12-13

## 1. 现状（实测，非推测）

`sys_role`（ADMIN/USER）与 `sys_user_role` 表**已经存在**（2026-09 建），但：

| 事实 | 实测值 |
|---|---|
| `sys_user_role` 行数 | **1**（数据没同步） |
| `sys_user.role` 分布 | ADMIN 1 人 / USER 5 人 |
| 真正生效的身份源 | `sys_user.role` 单字段 |
| 后端引用角色的文件 | **31 个** |
| 前端引用角色的文件 | **13 个** |

也就是说：多角色的表结构早就有了，但没人用；权限判定一路走单字段。

## 2. 目标

1. 身份源 = `sys_user_role` 关联出的**角色集合**
2. 权限 = 该集合下所有角色的授权**并集**
3. 任一角色为 `ADMIN` → 视为管理员（全权，与今日语义一致）
4. `sys_user.role` **保留但降级为展示字段**：不再参与任何权限判定，启动时做一致性校验并 WARN
5. 前端从「裸判 `role === 'ADMIN'`」改为「基于 `roles` 集合的 `isAdmin`」

## 3. 裁决记录

**R20：`SessionUser` 加 `Set<String> roles`，同时保留 `String role` 作为"主角色"。**
- 主角色规则：集合含 ADMIN → `ADMIN`；否则取字典序第一个；集合空 → 沿用 `sys_user.role` 的值（迁移期兜底）。
- 为什么保留：31 个后端文件里大量 `actor.role()` 只用于展示/日志/审计，让它们零改动编译通过；
  真正判权的点（`AdminGuard`、`PermissionGuard`、`AuthInterceptor`）逐个改成读 `roles`。
- 代价：同一概念有两个字段，靠 javadoc 与一致性校验约束用法。

**R21：多角色权限取并集；任一 ADMIN 即管理员全权。**
- `PermissionGuard.allows(Set<String> roles, …)`：集合含 `"ADMIN"` → true；否则看 `granted` 并集。
- 为什么：标准 RBAC 语义；也保证现有 ADMIN 账号行为不变（R21 的关键回归点）。

**R22：数据回填放在 V25 迁移里，且幂等。**
- `INSERT IGNORE INTO sys_user_role (user_id, role_id) SELECT u.id, r.id FROM sys_user u JOIN sys_role r ON r.code = u.role`。
- 为什么幂等：迁移可能在已有部分数据的库上重跑（本地/客户环境）；`IGNORE` 让重复插入不报错。
- 同时为 `sys_user_role` 补 `tenant_id`？**不补**——租户隔离在 `sys_user.tenant_id` 上，角色是平台级。

**R23：一致性校验只 WARN，不改数据。**
- 启动时（`DataInitializer` 已有的钩子）比对 `sys_user.role` 与 `sys_user_role` 推出的主角色，不一致则打 WARN 并列出差异。
- 为什么不自动修复：迁移期的差异可能是运维有意为之（手工加角色），静默改写会掩盖真实配置问题。

**R24：前端统一由 `usePermissions` 暴露 `roles` 与 `isAdmin`，页面不再裸判 `role`。**
- `isAdmin = roles.includes('ADMIN')`；`roles` 空时回退到单值 `role`（兼容旧后端响应）。
- 为什么集中在 hook 里：13 个文件各自判断必然漂移，且将来改成"按权限码判断"时只需动一处。

## 4. 分批计划

### 批次 1：后端地基（不碰行为，先让数据与集合就位）
1. `V25__user_role_backfill.sql` + 回滚：回填 `sys_user_role`；给 `sys_role.code` 加唯一索引（已有 UNI）
2. `RoleAssignmentService`（或直接放 `AuthService`）：`rolesOf(long userId)` → `Set<String>`，SQL 联表 `sys_user_role`+`sys_role`
3. `SessionUser` 加 `roles`（canonical 构造器接受 `Set<String>`，派生 `role`）
4. 登录路径与 `currentUser` 填充 `roles`

### 批次 2：后端判权点改造（真正生效的一步）
5. `PermissionService.grantedTo(Set<String> roles)` 并集版本（保留单参重载委托给它）
6. `PermissionGuard.allows(Set<String>, …)`
7. `AdminGuard.requireAdmin()` 读 `roles`
8. `AuthInterceptor`：`ADMIN_ENDPOINTS`、`isAdminAction`、`resolvePermission` 全部改集合
9. `/me` 返回 `role`（主）+ `roles` + `permissions`（并集）
10. 启动一致性校验 WARN

### 批次 3：前端改造
11. `usePermissions` 暴露 `roles` / `isAdmin`
12. `Layout.jsx`、`Customer*`（3 个）、`SelectCustomer`、`CustomerGate`、`SystemSetting`、
    `KnowledgePage`、`ScanDetail`、`RiskDetail`、`CopilotDrawer`、`RolePermissions`、`Login`
    全部改成基于 `isAdmin` 或权限码
13. 前端用例跟着改（13 个文件对应的测试）

### 批次 4：验证
14. 后端全量 + 前端全量
15. 端到端：ADMIN 账号全通；USER 账号：撤销权限后按钮消失且接口 403；
    **双角色用户**（USER+ADMIN）通过 ADMIN 路径；`sys_user.role` 与 `sys_user_role` 不一致时 WARN 出现

## 5. 回退方案

| 层 | 回退方式 |
|---|---|
| 数据 | `V25` 回滚脚本 `DELETE FROM sys_user_role`（回填的那批）——但会连手工数据一起删，故回滚脚本先备份到 `_backup` 表 |
| 代码 | 读身份源回退只需把 `rolesOf()` 改回 `Set.of(user.role)`；`SessionUser.role` 始终保留，31 个文件无需回滚 |
| 前端 | `isAdmin` 回退为 `role === 'ADMIN'` |

**关键回退性质**：本次迁移不删除任何列、不改任何现有列的类型，所以 DDL 层面的回退只需删 `sys_user_role` 的新增行。

## 6. 验收标准

- [ ] `sys_user_role` 回填后 6 个用户各 1 行，且与 `sys_user.role` 一致
- [ ] ADMIN 账号：所有端点行为**与迁移前完全一致**（这是最重要的一条）
- [ ] USER 账号：现有 7 项权限行为不变
- [ ] 双角色用户（USER+ADMIN）：能进 ADMIN 端点，`/me` 返回 `roles` 含两者
- [ ] 仅 USER 角色用户：`/api/audit` 403、`/api/system/users` 403
- [ ] 前端：USER 看不到管理菜单；ADMIN 看得到
- [ ] 一致性校验：手工删掉一行 `sys_user_role` 后重启，日志出现 WARN
