# 角色动作权限模型 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让平台具备「角色 → 动作」级别的操作鉴权，页面路径与后续的 AI 动作路径共用同一套判定。

**Architecture:** 两张表（`permission` 动作清单、`role_permission` 角色授权）承载配置；`@RequirePermission` 注解标在每个写端点上；`AuthInterceptor` 在完成身份注入后统一判定，判定逻辑抽成静态纯函数以便无 Spring 上下文单测。ADMIN 在代码层恒定放行，避免权限配错导致无法自救。迁移种子把「当前实际行为」写入数据，保证上线零行为变化。

**Tech Stack:** Java 21 / Spring Boot 3.3.5 / Flyway / JdbcTemplate；React 18 + MUI v5 + vitest

**Spec:** `docs/superpowers/specs/2026-12-13-role-permission-model-design.md`

## Global Constraints

- 迁移版本：本项目占 **V23**（仓库现有最高 V22）；后续 Copilot 动作项目占 V24
- 回滚脚本位置与命名：`spring-api/src/main/resources/db/rollback/V23__role_permission.rollback.sql`
- 权限串命名：`模块:动作`，全小写（如 `finding:review`）
- 已有前端枚举 `web/src/access/permissions.ts` 中的权限串必须复用，不得改名：`finding:review`、`finding:retest`、`scan:create`、`scan:cancel`、`asset:edit`、`project:edit`
- 身份源：`sys_user.role`（varchar，`ADMIN`/`USER`），不改登录流程、不迁移 `sys_user_role`
- ADMIN 恒定放行写在代码里，不写在数据里
- 测试风格：仓库现有测试全部是纯单元测试 + Mockito，**不使用 MockMvc / @SpringBootTest**；判定逻辑必须抽成可直接调用的静态方法
- 本轮只保护写端点（POST/PUT/DELETE），GET 不改数据、不纳入

## Review Focus

1. **权限表为空或角色代码不匹配**（如用户角色是 `ROLE_ADMIN`、`admin` 小写）——期望：非 ADMIN 一律 403 且日志可查，绝不因大小写差异误放行
2. **迁移种子遗漏某个权限**——期望：上线后普通用户仍能做原来能做的全部 7 个动作（这是零回归的判据）
3. **新增写端点忘记加注解**——期望：注解覆盖测试失败，而不是静默变成无保护
4. **权限被 `enabled=0` 停用后仍有旧授权行**——期望：判定为未授予（停用立即生效），不是继续放行
5. **管理员自己把 USER 权限全清空后再登录**——期望：仍能做所有动作（ADMIN 恒定放行），且能进入权限页改回来

---

### Task 1: V23 迁移、回滚与种子

**Files:**
- Create: `spring-api/src/main/resources/db/migration/V23__role_permission.sql`
- Create: `spring-api/src/main/resources/db/rollback/V23__role_permission.rollback.sql`
- Test: `spring-api/src/test/java/com/opensca/api/permission/PermissionSeedTest.java`

**Interfaces:**
- Consumes: 无
- Produces: 表 `permission(code, name, module, description, enabled, created_at)`、表 `role_permission(role_code, permission, granted_at, granted_by)`；7 个权限串与 ADMIN/USER 的全量授权

- [ ] **Step 1: 写迁移脚本**

`V23__role_permission.sql` 内容（顺序敏感：先建表、再插权限、最后插授权）：

```sql
CREATE TABLE permission (
  code        VARCHAR(64)  NOT NULL PRIMARY KEY,
  name        VARCHAR(120) NOT NULL,
  module      VARCHAR(64)  NOT NULL,
  description VARCHAR(500) NOT NULL DEFAULT '',
  enabled     TINYINT(1)   NOT NULL DEFAULT 1,
  created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE role_permission (
  role_code  VARCHAR(64) NOT NULL,
  permission VARCHAR(64) NOT NULL,
  granted_at TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
  granted_by VARCHAR(120) NOT NULL DEFAULT '',
  PRIMARY KEY (role_code, permission),
  CONSTRAINT fk_rp_permission FOREIGN KEY (permission) REFERENCES permission(code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO permission (code, name, module, description) VALUES
  ('finding:review',    '风险复核',     'finding',     '确认/误报/已修复/不修复'),
  ('finding:retest',    '发起复测',     'finding',     '对已处置风险发起复测'),
  ('remediation:draft', '整改草稿维护', 'remediation', '创建/修改/删除整改草稿'),
  ('scan:create',       '发起扫描',     'scan',        '创建扫描任务'),
  ('scan:cancel',       '取消扫描',     'scan',        '取消进行中的扫描'),
  ('project:edit',      '项目维护',     'project',     '创建与修改项目'),
  ('asset:edit',        '资产维护',     'asset',       '创建/修改/删除资产');

INSERT INTO role_permission (role_code, permission, granted_by)
  SELECT 'ADMIN', code, 'migration' FROM permission
  UNION ALL
  SELECT 'USER',  code, 'migration' FROM permission;
```

- [ ] **Step 2: 写回滚脚本**

`V23__role_permission.rollback.sql`：`DROP TABLE IF EXISTS role_permission;` 然后 `DROP TABLE IF EXISTS permission;`（先删子表，外键约束要求此顺序）

- [ ] **Step 3: 写种子断言测试**

`PermissionSeedTest` 用 JdbcTemplate 直查（`@SpringBootTest` 不可用，改为读迁移 SQL 文件做静态断言，或注入真实 JdbcTemplate 时用 `@JdbcTest`）：

断言：
- `permission` 表恰好 7 行，code 集合等于 `{finding:review, finding:retest, remediation:draft, scan:create, scan:cancel, project:edit, asset:edit}`
- `role_permission` 中 `role_code='ADMIN'` 有 7 行、`role_code='USER'` 有 7 行
- 每个 `role_permission.permission` 都能在 `permission.code` 找到（外键已保证，但断言显式化）

- [ ] **Step 4: 跑测试确认通过**

Run: `cd spring-api && mvn -B -ntp test -Dtest=PermissionSeedTest`
Expected: PASS，7 + 7 + 7 断言全绿

- [ ] **Step 5: 启动验证种子真的进了库**

Run: `docker compose up -d --force-recreate spring-api && sleep 30 && docker exec opensca-mysql mysql -uopensca -p"$MYSQL_PWD" opensca -N -e "SELECT role_code, COUNT(*) FROM role_permission GROUP BY role_code"`
Expected: `ADMIN 7` 与 `USER 7` 两行

- [ ] **Step 6: Commit**

```bash
git add spring-api/src/main/resources/db/migration/V23__role_permission.sql \
        spring-api/src/main/resources/db/rollback/V23__role_permission.rollback.sql \
        spring-api/src/test/java/com/opensca/api/permission/PermissionSeedTest.java
git commit -m "feat(permission): V23 权限表与角色授权，种子保持现状零回归"
```

---

### Task 2: 权限查询服务

**Files:**
- Create: `spring-api/src/main/java/com/opensca/api/permission/PermissionService.java`
- Test: `spring-api/src/test/java/com/opensca/api/permission/PermissionServiceTest.java`

**Interfaces:**
- Consumes: 表 `permission` / `role_permission`（Task 1）
- Produces:
  - `Set<String> PermissionService.grantedTo(String role)` —— 该角色**已授予且权限未停用**的权限串集合；`role` 为 null/空白返回空集（不抛异常）
  - `Map<String, List<String>> PermissionService.grantsByRole()` —— 全部角色的授权（供管理界面）
  - `List<Map<String, Object>> PermissionService.catalog()` —— 权限清单（code/name/module/description/enabled）

- [ ] **Step 1: 写失败测试**

`PermissionServiceTest`（Mockito mock `JdbcTemplate`）：

```java
@Test void 已授予且启用的权限才返回() {
  // queryForList 返回 [{permission: "finding:review"}, {permission: "scan:create"}]
  assertThat(service.grantedTo("USER"))
      .containsExactlyInAnyOrder("finding:review", "scan:create");
}

@Test void 权限被停用后视为未授予() {
  // 联表查询带 p.enabled = 1，若 DB 返回空则集合为空
  assertThat(service.grantedTo("USER")).isEmpty();
}

@Test void 空角色返回空集不抛异常() {
  assertThat(service.grantedTo(null)).isEmpty();
  assertThat(service.grantedTo("  ")).isEmpty();
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `mvn -B -ntp test -Dtest=PermissionServiceTest`
Expected: FAIL —— `PermissionService` 不存在

- [ ] **Step 3: 实现 `PermissionService`**

`grantedTo` 的 SQL 必须在联表处过滤停用：

```sql
SELECT rp.permission FROM role_permission rp
JOIN permission p ON p.code = rp.permission
WHERE rp.role_code = ? AND p.enabled = 1
```

`role` 先 `trim()`；空白直接返回 `Set.of()`，不查库。

- [ ] **Step 4: 跑测试确认通过**

Run: `mvn -B -ntp test -Dtest=PermissionServiceTest`
Expected: PASS（3 个用例）

- [ ] **Step 5: Commit**

```bash
git add spring-api/src/main/java/com/opensca/api/permission/PermissionService.java \
        spring-api/src/test/java/com/opensca/api/permission/PermissionServiceTest.java
git commit -m "feat(permission): 权限查询服务（停用权限视为未授予）"
```

---

### Task 3: 注解与静态判定

**Files:**
- Create: `spring-api/src/main/java/com/opensca/api/permission/RequirePermission.java`
- Create: `spring-api/src/main/java/com/opensca/api/permission/NoPermissionRequired.java`
- Create: `spring-api/src/main/java/com/opensca/api/permission/PermissionGuard.java`
- Test: `spring-api/src/test/java/com/opensca/api/permission/PermissionGuardTest.java`

**Interfaces:**
- Consumes: 无
- Produces:
  - `@interface RequirePermission { String value(); }`（`RUNTIME` / `METHOD` 目标）
  - `@interface NoPermissionRequired { }`（标记「已评估、无需权限」，供覆盖测试豁免）
  - `static String PermissionGuard.requiredPermission(Method method)` —— 返回注解里的权限串；无 `@RequirePermission` 返回 `null`
  - `static boolean PermissionGuard.allows(String role, String permission, Set<String> granted)` —— ADMIN 恒定 true；`permission` 为 null 时 true；否则 `granted.contains(permission)`

- [ ] **Step 1: 写失败测试**

`PermissionGuardTest`：

```java
@Test void 管理员恒定放行即使权限未授予() {
  assertThat(PermissionGuard.allows("ADMIN", "finding:review", Set.of())).isTrue();
}

@Test void 普通用户按授予集合判定() {
  assertThat(PermissionGuard.allows("USER", "finding:review", Set.of("finding:review"))).isTrue();
  assertThat(PermissionGuard.allows("USER", "finding:review", Set.of("scan:create"))).isFalse();
}

@Test void 角色大小写与未知角色按未授予处理() {
  // 只认 ADMIN 这一种管理员写法；'admin'、'ROLE_ADMIN' 都不算管理员，避免误放行
  assertThat(PermissionGuard.allows("admin", "finding:review", Set.of())).isFalse();
  assertThat(PermissionGuard.allows("ROLE_ADMIN", "finding:review", Set.of())).isFalse();
  assertThat(PermissionGuard.allows(null, "finding:review", Set.of())).isFalse();
}

@Test void 无注解的方法不需要权限() throws Exception {
  Method m = PermissionGuardTest.class.getDeclaredMethod("undecorated");
  assertThat(PermissionGuard.requiredPermission(m)).isNull();
  assertThat(PermissionGuard.allows("USER", null, Set.of())).isTrue();
}

@RequirePermission("finding:review")
private void decorated() {}

private void undecorated() {}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `mvn -B -ntp test -Dtest=PermissionGuardTest`
Expected: FAIL —— 注解与 `PermissionGuard` 不存在

- [ ] **Step 3: 实现注解与 `PermissionGuard`**

`allows` 注意大小写：只接受精确 `"ADMIN"`（与现有 `AuthInterceptor` 的 `"ADMIN".equals(role)` 口径一致）。

- [ ] **Step 4: 跑测试确认通过**

Run: `mvn -B -ntp test -Dtest=PermissionGuardTest`
Expected: PASS（4 个用例）

- [ ] **Step 5: Commit**

```bash
git add spring-api/src/main/java/com/opensca/api/permission/ \
        spring-api/src/test/java/com/opensca/api/permission/PermissionGuardTest.java
git commit -m "feat(permission): RequirePermission 注解与静态判定（ADMIN 恒定放行）"
```

---

### Task 4: 拦截器接入

**Files:**
- Modify: `spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java:120-142`
- Test: `spring-api/src/test/java/com/opensca/api/config/AuthInterceptorPermissionTest.java`

**Interfaces:**
- Consumes: `PermissionGuard.requiredPermission(Method)` / `PermissionGuard.allows(role, permission, granted)`（Task 3）、`PermissionService.grantedTo(role)`（Task 2）
- Produces:
  - `static boolean AuthInterceptor.resolvePermission(Method method, String role, Set<String> granted)` —— 纯判定，不依赖 HttpServletRequest，供单测直接调用；语义等价于「拦截器里实际执行的那一步」
  - 行为增强：带 `@RequirePermission` 的写端点对无权限角色返回 403

- [ ] **Step 1: 写失败测试**

把「判定是否需要查库、以及查完怎么定」抽成包级静态方法 `resolvePermission(Method, String role, Set<String> granted)` 便于测试；测试它：

```java
@Test void 有注解且无权限时拒绝() { ... 返回 false ... }
@Test void 有注解但管理员时放行() { ... }
@Test void 无注解时不需要查库即放行() { ... }
```

再加一个真实链路测试：mock `AuthService.requireSession` 返回 `role=USER`，`PermissionService.grantedTo("USER")` 返回空集，构造带 `@RequirePermission("finding:review")` 的 handler，断言 `preHandle` 返回 false 且响应 403。

- [ ] **Step 2: 跑测试确认失败**

Run: `mvn -B -ntp test -Dtest=AuthInterceptorPermissionTest`
Expected: FAIL

- [ ] **Step 3: 在 `AuthInterceptor.preHandle` 插入判定**

插入位置：现有 `isAdminAction` 判定之后、`request.setAttribute("currentUser", user)` 之前。

规则：
- 用 `handler instanceof HandlerMethod` 取 `Method`；不是 `HandlerMethod` 直接跳过（静态资源等）
- 有 `@NoPermissionRequired` → 跳过
- `requiredPermission == null` → 跳过
- 否则 `granted = permissionService.grantedTo(user.role())`，`allows(...)` 为 false 时：`log.warn("动作权限不足: method={} path={} role={} permission={}", ...)` 并 `writeError(response, 403, "权限不足：需要 " + permission)`

构造器新增 `PermissionService` 依赖（注意：仓库踩过「多构造器 + Spring 6.1 回落到无参构造」的坑，构造器上加 `@Autowired` 或保持单一构造器）。

- [ ] **Step 4: 跑测试确认通过**

Run: `mvn -B -ntp test -Dtest=AuthInterceptorPermissionTest,AuthInterceptorTest`
Expected: PASS（含既有的 `AuthInterceptorTest` 不回归）

- [ ] **Step 5: Commit**

```bash
git add spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java \
        spring-api/src/test/java/com/opensca/api/config/AuthInterceptorPermissionTest.java
git commit -m "feat(permission): 拦截器统一判定动作权限并记录拒绝日志"
```

---

### Task 5: 给 7 个写端点加注解 + 覆盖测试

**Files:**
- Modify: `spring-api/src/main/java/com/opensca/api/finding/FindingController.java`（review / retest）
- Modify: `spring-api/src/main/java/com/opensca/api/scan/ScanController.java`（创建 / cancel）
- Modify: `spring-api/src/main/java/com/opensca/api/project/ProjectController.java`（创建 / 更新）
- Modify: `spring-api/src/main/java/com/opensca/api/asset/AssetController.java`（创建 / 更新 / 删除）
- Modify: `spring-api/src/main/java/com/opensca/api/ai/RemediationDraftController.java`（创建 / 更新 / 删除 / review）
- Test: `spring-api/src/test/java/com/opensca/api/permission/PermissionAnnotationCoverageTest.java`

**Interfaces:**
- Consumes: `@RequirePermission`（Task 3）
- Produces: 受保护的写端点集合

- [ ] **Step 1: 写覆盖测试（先红）**

`PermissionAnnotationCoverageTest` 用反射扫描 5 个 Controller 类的全部方法，断言：

```java
@Test void 所有写端点都有权限注解或显式豁免() {
  for (Class<?> controller : List.of(FindingController.class, ScanController.class,
      ProjectController.class, AssetController.class, RemediationDraftController.class)) {
    for (Method m : controller.getDeclaredMethods()) {
      boolean write = m.isAnnotationPresent(PostMapping.class)
          || m.isAnnotationPresent(PutMapping.class)
          || m.isAnnotationPresent(DeleteMapping.class);
      if (!write) continue;
      boolean guarded = m.isAnnotationPresent(RequirePermission.class)
          || m.isAnnotationPresent(NoPermissionRequired.class);
      assertThat(guarded).as(controller.getSimpleName() + "#" + m.getName()).isTrue();
    }
  }
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `mvn -B -ntp test -Dtest=PermissionAnnotationCoverageTest`
Expected: FAIL 并逐个列出缺注解的方法名（这份清单就是 Step 3 的待办）

- [ ] **Step 3: 逐个加注解**

| 端点 | 权限 |
|---|---|
| `POST /api/findings/{id}/review` | `finding:review` |
| `POST /api/findings/{id}/retest` | `finding:retest` |
| `POST /api/scans` | `scan:create` |
| `POST /api/scans/{id}/cancel` | `scan:cancel` |
| `POST /api/projects`、`PUT /api/projects/{id}` | `project:edit` |
| `POST /api/assets`、`PUT/DELETE /api/assets/{id}` | `asset:edit` |
| `POST /api/remediation-drafts`、`PUT/DELETE /api/remediation-drafts/{id}`、`POST /{id}/review` | `remediation:draft` |

本次**不**加注解但属于写方法的（如同扫描的 `reingest`、`attach-project`、`upload-url`）：
加 `@NoPermissionRequired` 并在注解的 javadoc 写一行理由（本轮范围外，后续项目 2 一并处理）。

- [ ] **Step 4: 跑测试确认通过**

Run: `mvn -B -ntp test -Dtest=PermissionAnnotationCoverageTest`
Expected: PASS

- [ ] **Step 5: 跑全量后端测试，确认既有行为未变**

Run: `cd spring-api && mvn -B -ntp test`
Expected: 全绿（约 305 个），无新增失败

- [ ] **Step 6: Commit**

```bash
git add spring-api/src/main/java/com/opensca/api/ \
        spring-api/src/test/java/com/opensca/api/permission/PermissionAnnotationCoverageTest.java
git commit -m "feat(permission): 7 个动作的写端点加权限注解，覆盖测试防漏加"
```

---

### Task 6: 权限查询与保存接口

**Files:**
- Create: `spring-api/src/main/java/com/opensca/api/permission/PermissionController.java`
- Modify: `spring-api/src/main/java/com/opensca/api/auth/AuthController.java`（`/me` 增加 `permissions`）
- Modify: `spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java`（`/api/system/permissions` 加入 `ADMIN_ENDPOINTS`）
- Test: `spring-api/src/test/java/com/opensca/api/permission/PermissionControllerTest.java`

**Interfaces:**
- Consumes: `PermissionService.catalog()` / `grantsByRole()` / `grantedTo(role)`（Task 2）
- Produces:
  - `GET /api/system/permissions` → `{catalog: [...], grants: {ADMIN: [...], USER: [...]}, adminAlwaysAll: true}`（ADMIN only）
  - `PUT /api/system/permissions/{roleCode}` body `{permissions: ["finding:review", ...]}` → 覆盖保存，写审计（ADMIN only）
  - `GET /api/auth/me` 响应新增 `permissions: [...]`（当前用户实际可执行的权限串）

- [ ] **Step 1: 写失败测试**

`PermissionControllerTest`（mock `PermissionService` + `JdbcTemplate` + `AuditService`）：

```java
@Test void 保存时非法权限串被拒绝() {
  // 传入 'not:a:permission' → IllegalArgumentException
}

@Test void 保存时忽略大小写差异但去重() { ... }

@Test void 保存写审计含新增与移除() { ... verify auditService.record(...) }
```

- [ ] **Step 2: 跑测试确认失败**

Run: `mvn -B -ntp test -Dtest=PermissionControllerTest`
Expected: FAIL

- [ ] **Step 3: 实现 Controller 与 `/me` 扩展**

`PUT` 的校验顺序：
1. 目标角色必须存在于 `sys_role.code`（或 `ADMIN`/`USER`），否则 400
2. 每个权限串必须存在于 `permission` 表，否则 400 并列明非法项
3. 覆盖式写入：先 `DELETE FROM role_permission WHERE role_code = ?`，再批量插入
4. 审计 `action=UPDATE_ROLE_PERMISSION`，`targetId=roleCode`，`detail` 含 `added` / `removed` 两个数组

`/me` 里 `permissions` 用 `grantedTo(user.role())`，ADMIN 时返回 `catalog` 全部 code（保持「管理员恒有全部」的一致表达）。

- [ ] **Step 4: 跑测试确认通过**

Run: `mvn -B -ntp test -Dtest=PermissionControllerTest`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add spring-api/src/main/java/com/opensca/api/permission/PermissionController.java \
        spring-api/src/main/java/com/opensca/api/auth/AuthController.java \
        spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java \
        spring-api/src/test/java/com/opensca/api/permission/PermissionControllerTest.java
git commit -m "feat(permission): 权限清单/保存接口与 /me 返回当前用户权限"
```

---

### Task 7: 前端权限状态与按钮收敛

**Files:**
- Modify: `web/src/api/client.js`（`getMe` 已存在，无需改；新增 `getPermissions` / `saveRolePermissions`）
- Modify: `web/src/access/permissions.ts`（保留枚举，新增纯函数 `hasPermission`）
- Create: `web/src/hooks/usePermissions.js`
- Modify: `web/src/components/Layout.jsx:136-150`（注入权限集合）
- Modify: `web/src/pages/RiskDetail.jsx`（复核/复测按钮按权限显示）
- Test: `web/src/test/permissions.test.jsx`

**Interfaces:**
- Consumes: `GET /api/auth/me` 的 `permissions`（Task 6）
- Produces:
  - `hasPermission(granted: string[], code: string): boolean`
  - `usePermissions(): { permissions: string[], loading: boolean, has: (code) => boolean }`

- [ ] **Step 1: 写失败测试**

```js
it('管理员拥有全部权限', () => { ... hasPermission(ALL, 'finding:review') === true ... })
it('普通用户只按给定集合判定', () => { ... hasPermission(['scan:create'], 'finding:review') === false ... })
it('集合为空时不因 undefined 崩溃', () => { ... hasPermission(undefined, 'x') === false ... })
it('权限未加载完成前按钮不显示（fail-closed）', () => { ... loading 为 true 时 has() 返回 false ... })
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cd web && npx vitest run src/test/permissions.test.jsx`
Expected: FAIL

- [ ] **Step 3: 实现 `hasPermission` 与 `usePermissions`**

`has` 在 `loading` 为 true 时返回 `false`（fail-closed：宁可少显示按钮，也不要显示一个点了会 403 的按钮）。

- [ ] **Step 4: 跑测试确认通过**

Run: `cd web && npx vitest run src/test/permissions.test.jsx`
Expected: PASS

- [ ] **Step 5: 接入 `RiskDetail` 与 `Layout`**

`RiskDetail` 的复核/复测按钮：`has('finding:review')` / `has('finding:retest')` 为 false 时隐藏（不是 disabled——disabled 会让人以为功能坏了）。
`Layout` 现有的 `isAdmin` 判定保持不变（导航分组仍按 ADMIN），权限只用于动作按钮。

- [ ] **Step 6: 跑前端全量测试**

Run: `cd web && npm run typecheck && npx eslint src && npx vitest run`
Expected: typecheck 0、eslint 0、测试全绿（现有 332 个 + 新增）

- [ ] **Step 7: Commit**

```bash
git add web/src/access/permissions.ts web/src/hooks/usePermissions.js \
        web/src/api/client.js web/src/components/Layout.jsx \
        web/src/pages/RiskDetail.jsx web/src/test/permissions.test.jsx
git commit -m "feat(permission): 前端权限状态与动作按钮收敛（未加载时 fail-closed）"
```

---

### Task 8: 角色权限矩阵页

**Files:**
- Create: `web/src/pages/RolePermissions.jsx`
- Modify: `web/src/routes/registry.jsx`（`/system/permissions`，gate ADMIN）
- Modify: `web/src/components/navGroups.jsx`（平台管理 → 角色权限）
- Test: `web/src/test/RolePermissions.test.jsx`

**Interfaces:**
- Consumes: `GET /api/system/permissions`、`PUT /api/system/permissions/{roleCode}`（Task 6）
- Produces: 无

- [ ] **Step 1: 写失败测试**

```jsx
it('按模块分组渲染权限矩阵', async () => { ... 期望看到 '风险复核' 与 '发起扫描' ... })
it('勾选后保存调用覆盖式接口', async () => { ... 断言 payload 为完整权限数组 ... })
it('提示管理员恒有全部权限', async () => { ... 文案含 '管理员' 与 '恒有' ... })
it('保存失败展示原因', async () => { ... 后端 400 时显示后端 message ... })
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cd web && npx vitest run src/test/RolePermissions.test.jsx`
Expected: FAIL

- [ ] **Step 3: 实现页面**

- 上方说明卡：「管理员恒有全部权限，此处勾选只影响非管理员角色」
- 矩阵：行=权限（按 `module` 分组），列=ADMIN / USER；ADMIN 列全勾且禁用
- 保存按钮调 `PUT`，成功后刷新并显示提示

- [ ] **Step 4: 跑测试确认通过**

Run: `cd web && npx vitest run src/test/RolePermissions.test.jsx`
Expected: PASS

- [ ] **Step 5: 导航与路由**

`navGroups` 平台管理下加 `{ label: '角色权限', path: '/system/permissions', icon: <LockIcon /> }`；
`registry.jsx` 注册路由，gate 用现有 ADMIN 判定方式（参照 `/settings`）。
补一条 `Layout.nav.test` 断言：ADMIN 可见该入口，普通用户不可见。

- [ ] **Step 6: 跑全量前端测试 + 构建**

Run: `cd web && npm run typecheck && npx eslint src && npx vitest run && npm run build`
Expected: 全部 0 错误，测试全绿

- [ ] **Step 7: Commit**

```bash
git add web/src/pages/RolePermissions.jsx web/src/routes/registry.jsx \
        web/src/components/navGroups.jsx web/src/test/RolePermissions.test.jsx \
        web/src/test/Layout.nav.test.jsx
git commit -m "feat(permission): 角色权限矩阵页（管理员列只读，说明恒有全部权限）"
```

---

### Task 9: 部署与端到端验证

**Files:** 无代码改动

> **为什么这一步是手工验证而不是自动化集成测试**：规格 §6 要求「普通用户授予前 403、
> 授予后 200」的集成测试。但仓库全部测试都是纯单元测试 + Mockito，**没有任何
> MockMvc / @SpringBootTest 基建**（已实测确认）。为一个功能引入 Spring 测试上下文
> 属于新建测试架构，会是独立工作量，不在本计划范围内。因此这一步用真实容器做手工
> 验证，并把结论写入 commit message 留痕。若后续需要自动化，应单独起一个「集成测试
> 基建」项目。

**Interfaces:**
- Consumes: Task 1–8 全部
- Produces: 验证记录（写进 commit message）

- [ ] **Step 1: 重建并等待健康**

Run: `docker compose build spring-api && docker compose up -d --force-recreate spring-api`
Expected: `opensca-spring-api` healthy

- [ ] **Step 2: 验证迁移与种子**

Run: `docker exec opensca-mysql mysql -uopensca -p"$MYSQL_PWD" opensca -N -e "SELECT role_code, COUNT(*) FROM role_permission GROUP BY role_code"`
Expected: ADMIN 7 / USER 7

- [ ] **Step 3: 验证 `/me` 返回权限**

Run: 登录取 token 后 `GET /api/auth/me`，检查响应含 `permissions` 数组（ADMIN 应含 `finding:review`）
Expected: 数组存在且包含 7 项

- [ ] **Step 4: 验证普通用户被拒**

用非 ADMIN 账号对 `POST /api/findings/{id}/review` 发起请求；由于 Task 1 种子把 USER 也授予了，此步应先**撤销** USER 的 `finding:review`（调 `PUT /api/system/permissions/USER` 去掉它），再验 403，最后恢复
Expected: 撤销后 403 且日志出现 `动作权限不足`

- [ ] **Step 5: 验证管理员仍可执行**

ADMIN 账号做同样请求
Expected: 200

- [ ] **Step 6: 前端验收**

打开 `/system/permissions` 勾选/取消保存；确认风险详情页复核按钮按权限显隐
Expected: 保存成功、按钮显隐符合预期

- [ ] **Step 7: Commit 验证记录**

```bash
git commit --allow-empty -m "chore(permission): 部署验证——种子 7/7、USER 撤销后 403、ADMIN 恒通"
```
