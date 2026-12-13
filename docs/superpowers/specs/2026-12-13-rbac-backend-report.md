# C5 后端批次报告：身份源从 `sys_user.role` 迁到 `sys_user_role`

日期：2026-12-13
设计：`docs/superpowers/specs/2026-12-13-rbac-migration-design.md`（R20–R24）
分支：`master`（工作区直接施工，未建 worktree；`web/` 未改动）
状态：**完成**。后端全量 `468 run / 0 failures / 0 errors / 4 skipped`（基线 422），
V25 回填与回滚已在真实 MySQL 8.4 上实测通过（见 §5）。

---

## 1. 逐项改动

### 1.1 迁移 `V25__user_role_backfill.sql` + 回滚

- `spring-api/src/main/resources/db/migration/V25__user_role_backfill.sql:21-24`：
  单条 `INSERT IGNORE INTO sys_user_role (user_id, role_id) SELECT u.id, r.id FROM sys_user u JOIN sys_role r ON r.code = u.role`。
  - 幂等：`IGNORE` + 主键 `(user_id, role_id)`，重跑不中断（R22）。
  - 可移植：按 `sys_role.code` 联表，不写死角色 id（id 随环境重建变化）。
  - 不做破坏性 DDL：全脚本只有这一条 INSERT；不删列、不改类型、不 UPDATE `sys_user.role`。
  - 头部注释写明动机、回填口径、为什么不补 `tenant_id`（角色是平台级），并以
    `-- 回滚脚本：见 src/main/resources/db/rollback/V25__user_role_backfill.rollback.sql（手工执行）` 结尾，
    与 V23/V24 的 house style 一致。
- `spring-api/src/main/resources/db/rollback/V25__user_role_backfill.rollback.sql`：
  - `:18` 建 `sys_user_role_backup_v25`（主键 `(user_id, role_id)`，保留 `created_at` + `backed_up_at`）；
  - `:26-30` `INSERT IGNORE ... SELECT` 把**将要删除的整行**复制进备份表（回填口径 = 与当前
    `sys_user.role` 对应的那条关联行）；
  - `:32-36` `DELETE FROM sys_user_role WHERE EXISTS (SELECT 1 FROM sys_user_role_backup_v25 b WHERE b.user_id = ... AND b.role_id = ...)`，
    删除范围由备份表圈定，**不整表删**，因此手工加的第二角色保留（R23 精神：回滚不顺手"纠正"数据）。
  - 注释写明执行顺序（先停服务、再回滚数据、最后按需回退代码）、备份表可保留/可删、
    以及"若 `sys_user.role` 在回填后被改过，按现值反推可能圈错行，先备份是底线"。

### 1.2 `RoleService`（新）

- `spring-api/src/main/java/com/opensca/api/permission/RoleService.java`
  - `:35` `SELECT r.code FROM sys_user_role ur JOIN sys_role r ON r.id = ur.role_id WHERE ur.user_id = ?`
  - `:52` `Set<String> rolesOf(long userId)`：`Locale.ROOT` 大写、`trim`、丢弃 null/空白、`TreeSet`
    保证迭代顺序稳定；无行时返回不可变**空集**（不是 null）。
  - 不做缓存，与 `PermissionService` 同一取舍（避免"改了角色、在线用户仍按旧集合判权"）。

**放在 `permission` 包的理由**：数据的读侧属于授权域，与 `PermissionService` 构成"角色 → 权限"
链条的前半段；`auth` 包只负责令牌签发/会话解析，不该直接查角色表。这样依赖方向是
`auth → permission`（`AuthService` 依赖 `RoleService`），与真实关系一致，也不会成环。

### 1.3 `SessionUser`：集合 + 派生主角色

`AuthService.java:253` 起：

- 记录组件改为 `(long id, String username, String displayName, Set<String> roles, long expiresAt, Long tenantId)`。
- **规范构造器只接受集合**（`:261` 是单值 String 的**便利重载**，内部包成单元素集合）：
  因此不存在"集合说 USER、单值说 ADMIN"的不一致对象；单值调用点得到的是同源集合，二者永远自洽。
- `:281` `public static String primaryRole(Set<String>)`：集合含精确 `ADMIN` → `ADMIN`；否则字典序
  最小；空 → `null`。抽成静态纯函数让**启动一致性校验复用同一份派生规则**，避免检查与运行时给不同答案。
- `:295` `role()` 直接返回 `primaryRole(roles)`；`:306` `toMap()` 增加 `roles`。
- 构造器做防御性复制 + 排序（不可变、顺序稳定），**只过滤 null/空白，不 trim、不改大小写**：
  把 `" ADMIN "` 变成 `ADMIN` 等于悄悄扩大权限面。
- 兼容代价：单值/集合两个 6 参构造器使裸 `null` 作第 4 参无法确定重载，需 `(String) null` 强转
  （`SessionUserTest` 里已显式说明）；仓库现有调用点没有这种写法。

### 1.4 `AuthService`：登录下发 `roles`，解析兼容旧令牌

- 登录（`:93`）：`resolveRoles(userId, legacyRole)` → `RoleService.rolesOf`；关联表**一行都没有**时
  回退 `sys_user.role`（R20，注释说明这是迁移期兜底，不是正常路径）。
- JWT（`:106-107`）：同时写 `role`（主角色，旧客户端/网关只认它）与 `roles`（数组）。
- `userMap`（`:121`）增加 `roles`（登录响应与 `/me` 同源）。
- `parseToken`（`:188-196`）：优先 `roles` 声明；缺失/为空时把 `role` 包成 `Set.of(role)`。
  这是**硬不变式 1** 的落点。
- `rolesFromClaim`（`:219`）：接受 JSON 数组反序列化出的 `Collection`，也接受单个 String；其它类型
  按空集处理（畸形声明不能把用户变成"登录态无效"）。

### 1.5 `PermissionService`：并集 + 单值委托

- `PermissionService.java:90` `grantedTo(Set<String>)`：逐角色取授权后求**并集**（R21）；
  null/空集直接返回空集不查库；空元素跳过；结果不可变。
- `:67` `grantedTo(String)` 改为**委托**给集合版本（brief 要求），`:106` 私有 `grantedForRole` 是唯一的
  SQL 出口，`enabled = 1` 仍在联表处过滤（`:32`），停用位口径没有被绕过。

### 1.6 `PermissionGuard`

- `:47` `allows(Set<String> roles, String permission, Set<String> granted)`：集合含精确 `"ADMIN"` → 放行；
  否则 `permission == null` → 放行；`granted == null` → 拒绝（fail-closed）；否则看并集。
- `:68` 单值重载 `allows(String, …)` 委托给集合版本（`null` → 空集），所有既有调用点语义不变。
- javadoc 已从"只认精确的 ADMIN"改写为集合口径，并明确"大小写仍然敏感"及其与 `AdminGuard` 的分工。

### 1.7 `AdminGuard.requireAdmin()`

- `AdminGuard.java:27`：`actor == null || !isAdmin(actor.roles())` → `ForbiddenException`。
- `:44` `isAdmin(Set)`：`anyMatch(role -> "ADMIN".equalsIgnoreCase(role))`——**任一**角色为 ADMIN 即通过，
  大小写不敏感，与迁移前 `"admin".equalsIgnoreCase(role)` 同口径。

### 1.8 `AuthInterceptor`

- `:150` `Set<String> roles = user.roles();` 之后：
  - `ADMIN_ENDPOINTS` 前缀规则用 `isAdmin(roles)`（`:238`，精确 `contains("ADMIN")`，与迁移前
    `"ADMIN".equals(role)` 同口径）；
  - 逐动作管理员规则同样用 `isAdmin(roles)`，WARN 日志改打 `roles`（安全审计要看真实输入）；
  - `:183` `permissionService.grantedTo(roles)`（并集）+ `:262` `resolvePermission(Method, Set<String>, Set<String>)`。
- `SessionUser.role()` 只用于可读展示，不再参与任何判定。

### 1.9 `AuthController` `/me`

- `AuthController.java:61` 起：`roles` 与 `permissions` 都从同一份角色集合派生；
  `:77` `rolesOf(map)` 优先读 `roles`，只有 `role` 时包成单元素集合（与 `parseToken` 的旧令牌回退同口径），
  并保证响应里**一定有** `roles` 键（老会话对象/测试替身也不会让前端 `includes()` 崩）。
- `:112-119`：集合含 ADMIN → catalog 按 `enabled = 1` 过滤（R8 保持）；否则 `grantedTo(roles)` 并集。

### 1.10 启动一致性校验

- 新增 `spring-api/src/main/java/com/opensca/api/bootstrap/RoleConsistencyChecker.java`
  - `:57` `checkAndWarn()`：一条 `LEFT JOIN` 查全"用户 × 关联角色"（`LEFT JOIN` 而不是 INNER，
    否则"关联行缺失"这种最该报的情况会被整行筛掉）；`DataAccessException` 只 WARN 跳过，
    **观察手段不能变成启动准入条件**。
  - `:90` `mismatches(List<RoleRow>)` 纯函数：按用户分组 → `SessionUser.primaryRole(joinRoles)`
    → 与 `sys_user.role` 比较（两边 `trim + toUpperCase`，与 `AdminGuard` 的大小写口径一致，避免噪音）
    → 输出 `user=<name>(id=<n>): sys_user.role=… ≠ sys_user_role 推出主角色=…（roles=[…]）`；
    关联行缺失时单独提示"登录会回退到旧列"。
  - 只 `log.warn`，**不写任何数据**（R23）。
- `DataInitializer.java:33` 在 `seedAdmin()` + `seedDefaultTenantAndWorkspace()` **之后**调用
  （先播种再校验：默认管理员的关联行刚由 `seedUserRole` 写入，先校验会误报）。

### 1.11 额外必要改动（不在 1–10 清单内，但不变式 5 的必然结果）

`spring-api/src/main/java/com/opensca/api/system/UserAdminService.java`

- `:104` 新建用户时同时插一行 `sys_user_role`；`:163/:177` 显式改角色时**替换**关联行
  （`DELETE` + `INSERT IGNORE ... SELECT ... FROM sys_role WHERE code = ?`）。
- `:190-196` "最后一个启用管理员"的计数从 `UPPER(role) = 'ADMIN'` 改为联 `sys_user_role + sys_role`。

**为什么必须做**：不双写的话，管理面的提权/降权只改展示字段——"撤销某人管理员"会静默失效
（他重新登录仍按关联表里的旧 ADMIN 放行），而界面已经显示 USER。这是比报错危险得多的
"看起来生效、实际没生效"。同时 `countOtherEnabledAdmins` 读旧列会在两表不一致时把管理员数错。
两处都配了单测（见 §3）。

`spring-api/src/main/java/com/opensca/api/ai/action/CopilotActionService.java:188-190`：提案前的
权限前置校验从 `actor.role()` 改为 `actor.roles()` + `grantedTo(actor.roles())`——它也是一处判权点，
只读主角色会漏掉第二个角色授予的权限。

---

## 2. 五条硬不变式如何被守住

### 不变式 1：存量 JWT 不失效

- `AuthService.java:188-196`：先读 `roles` 声明，为空则 `Set.of(role)`；`role` 缺失则空集。
- 签发侧仍写 `role`（`:106`），因此新旧令牌对"单角色用户"给出完全相同的主角色。
- 测试：`AuthServiceTest.旧令牌只有role声明时回退为单元素集合`（用同一密钥手搓**不带 roles** 的令牌，
  走 `requireSession` 真实解析链路）；`新令牌优先使用roles声明而不是role()`；`role与roles声明都缺失时角色集合为空`。

### 不变式 2：ADMIN 行为逐字不变

- 准入（前缀/逐动作）：`AuthInterceptor.java:238` 精确 `contains("ADMIN")` ≡ 原 `"ADMIN".equals(role)`。
- 动作权限：`PermissionGuard.java:47` 精确 `contains("ADMIN")` ≡ 原 `"ADMIN".equals(role)`。
- 服务层管理员：`AdminGuard.java:44` 大小写不敏感 `equalsIgnoreCase("ADMIN")` ≡ 原实现。
- `/me`：`AuthController.java:113` 集合含 ADMIN → catalog + `enabled` 过滤（R8 不变）。
- 单角色用户的 `role()`：`primaryRole({ADMIN}) == "ADMIN"`，与旧字段逐字相同；`{USER}` → `USER`。
- 测试：`PermissionGuardTest.集合里任一ADMIN即管理员全权`/`集合里的小写admin也不提权`；
  `AdminGuardTest`（含 `Set.of("admin")` 保持迁移前可进管理面）；`AuthInterceptorPermissionTest.双角色用户通过管理员前缀端点`
  /`双角色用户通过逐动作管理员规则`/`双角色用户在动作权限上按管理员放行`；
  `AuthControllerTest.管理员展开全部启用权限且不含停用项`（用例改成 USER+ADMIN 双角色，仍走 catalog）。

### 不变式 3：31 个读 `role()` 的文件不改也能编译

- `SessionUser` 保留 `String role` 的 6 参构造器（`AuthService.java:261`）与 `role()` 访问器（`:295`）。
- 仓库内 `actor.role()` 调用点（`TenantScope`、`ScannerBusinessClient`、审计/日志等）**一行未改**，
  并且 `mvn test` 编译 58 个测试源文件 + 全部主源码通过。
- 行为上它们拿到的是派生主角色：单角色时与原值相同；多角色时含 ADMIN 取 ADMIN。

### 不变式 4：无破坏性 DDL

- V25 只有一条 `INSERT IGNORE`；`UserRoleBackfillMigrationTest.迁移不做破坏性DDL_sys_user_role列保留`
  断言脚本不含 `DROP TABLE` / `DROP COLUMN` / `ALTER TABLE` / `UPDATE sys_user`。
- 真实 MySQL 实测：回滚前后 `sys_user.role` 原值不变（见 §5 第 5 步输出）。

### 不变式 5：`sys_user.role` 不再是判权来源

判权点全部改读集合：`AuthInterceptor`（`:150/:183/:238/:262`）、`PermissionGuard:47`、
`AdminGuard:27/44`、`AuthController:113/119`、`CopilotActionService:190`、
`UserAdminService:190`（最后一个管理员计数）。

仍会读旧列的四类位置，均非"在线判权"：

| 位置 | 读旧列的原因 | 是否判权 |
|---|---|---|
| `AuthService` 登录 SELECT | 取 `role` 写 `role` 声明（旧客户端）、并在**关联表 0 行**时作 R20 兜底 | 兜底分支参与；仅在该用户完全没有关联行时生效（V25 后正常数据不会走到） |
| `RoleConsistencyChecker` | 作为**比较输入**去发现不一致 | 否（只 WARN） |
| `UserAdminService` 写/列表 | 旧列仍是展示字段（R20 要求保留） | 否 |
| `DataInitializer` 建管理员 | 写入展示字段 + 关联行 | 否 |

R20 兜底本身是设计明确要求的"迁移期保险"，且带 WARN 观察（一致性校验会把"关联行缺失"列出来）。

---

## 3. 测试

### 3.1 新增/扩展的用例

| 文件 | 用例 | 覆盖要求 |
|---|---|---|
| `permission/UserRoleBackfillMigrationTest`（新，3） | 按 code 联表回填且幂等 / 不做破坏性 DDL / 回滚先备份再删且删除范围由备份表圈定 | V25 静态断言 |
| `permission/RoleServiceTest`（新，4） | 无关联行返回空集 / 多角色大写 / SQL 联的是 `sys_user_role`+`sys_role` / 脏数据丢弃 | `rolesOf` 空集 |
| `auth/SessionUserTest`（新，6） | 含 ADMIN 取 ADMIN / 否则字典序第一 / 空集 null / 单值构造器包集合 / 不可变且排序 / `toMap` 带两字段 | R20 派生 |
| `auth/AuthServiceTest`（1→7） | 登录下发 roles 声明 / 新令牌优先 roles / **旧令牌回退单元素集合** / 关联表空回退旧列 / 两声明都缺为空 / 无效令牌拒绝 | parseToken 回退 |
| `permission/PermissionServiceTest`（9→13） | **多角色并集** / 空集合不查库 / 单元素集合与单值等价 / 空白元素忽略 | 并集 |
| `permission/PermissionGuardTest`（6→10） | **集合任一 ADMIN 全权** / 非 ADMIN 看并集 / 空集合与 null / 小写 admin 不提权 | 不变式 2 |
| `security/AdminGuardTest`（新，5） | 任一 ADMIN 通过 / 仅 USER 拒绝 / 大小写不敏感 / 未登录与空集合 / 旧单值构造器行为不变 | any-ADMIN |
| `config/AuthInterceptorPermissionTest`（16→21） | 判定全部改集合入参 / **双角色过前缀端点** / **双角色过逐动作规则** / 多角色并集 | 拦截器 |
| `auth/AuthControllerTest`（3→4） | 普通用户并集 / **多角色管理员走 catalog** / 多角色并集 / 角色缺失为空；三处断言 `role` 与 `roles` 同时存在 | `/me` 两字段 |
| `bootstrap/RoleConsistencyCheckerTest`（新，6） | 不一致 WARN 且点名用户与两个值 / 关联行缺失提示回退 / 全一致不打 WARN / 大小写差异不算不一致 / 多角色按集合派生 / 查询失败只 WARN | 一致性校验 |
| `system/UserAdminServiceTest`（6→9） | 新建用户同步关联表 / 改角色同步关联表 / 最后管理员计数读关联表 | §1.11 |

### 3.2 全量结果

```
cd spring-api
$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'; $env:TEMP=$env:TMP
mvn -B -ntp test
```

```
[WARNING] Tests run: 468, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS
[INFO] Total time:  30.798 s
MVN_EXIT=0
```

- 基线 422 → 468（新增 46 个用例，全部通过），0 failures / 0 errors 保持不变。
- 4 个 skipped 是仓库既有：`AssetServiceTenantIsolationTest`（Testcontainers，本机 Docker 守护进程
  不被 Testcontainers 识别，3 个用例跳过）+ `LibpackServiceTest`（1 个）。
- **没有新增任何 Spring 测试上下文**（无 `@SpringBootTest` / `@JdbcTest` / MockMvc）；
  全部是 JUnit 5 + Mockito + AssertJ，日志断言用 logback `ListAppender`（仓库既有做法）。

### 3.3 RED 证据（诚实记录）

- V25 静态断言：先写测试、后写脚本 —— 首跑 3 个用例全红（`AssertionError: 读不到 …/V25__user_role_backfill.sql`）。
- 引入新 API 的用例（`RoleService`、`SessionUser` 集合构造器、`grantedTo(Set)`、`allows(Set)`、
  `resolvePermission(Set)`）：Java 里 API 不存在时 RED 表现为**编译失败**（2 轮真实编译错误：
  `找不到符号 stream()`、`对 SessionUser 的引用不明确`），补实现后转绿。
- 行为级 RED（先红后绿、可复现）：
  - `UserAdminServiceTest.update_改角色同步写关联表`：实现前 `Wanted but not invoked`（2 failures）→ 实现后绿；
  - `UserAdminServiceTest.最后管理员判定读关联表…`：实现前 1 个 `AssertionError` → 改 SQL 后绿；
  - `RoleConsistencyCheckerTest` 是"测试先写、实现随后"，首跑即绿，因此补做了一次**变异验证**：
    把 `Objects.equals(...)` 临时改成 `if (true)` → 2 个用例变红（证明用例真能逮住"漏报不一致"）→ 还原。

---

## 4. 迁移验证方法与实测

### 4.1 自动化（可入库的守门）

`UserRoleBackfillMigrationTest` 断言的是**脚本会长成什么样**（与 V23/V24 的 static-assert 同口径）：
回填必须按 `r.code = u.role` 联表、必须 `INSERT IGNORE`、必须 `SELECT u.id, r.id`；迁移不得含
`DROP/ALTER/UPDATE sys_user`；回滚必须先 `CREATE TABLE … _backup_v25`、再复制整行、再按备份表删除
（顺序断言 + 删除范围断言）。谁把联表条件改成硬编码 id、删掉 `IGNORE`、或把回滚顺序写反，这里必红。

### 4.2 真实 MySQL 实测（本次已做）

本机 Docker 可用，但 `mysql:8.0` 拉取被网络阻断，改用本地 `public.ecr.aws/docker/library/mysql:8.4`
起一次性容器（`docker run -d --rm … mysql`，MySQL 8.4.13），**在容器内**按版本顺序执行全部迁移
（把 SQL 文件 `docker cp` 进容器再 `mysql < file`，避免 Windows 管道按控制台代码页转换中文导致误报），
再跑人工场景：

```
=== 1. apply V1..V24 ===           全部 OK（24 个脚本）
=== 2. sys_user: alice=ADMIN, bob=USER；sys_user_role 0 行；sys_role=ADMIN,USER
=== 3. apply V25 (first run) ===   APPLIED；alice ADMIN / bob USER；rows=2
=== 4. apply V25 again ===         APPLIED；rows=2（幂等）
=== 5. bob 手工加 ADMIN（USER+ADMIN，rows=3）
        apply rollback →  backup: alice/ADMIN(created_at 15:22:33), bob/USER(15:22:33)
                            live  : bob/ADMIN  ← 手工多角色保留
                            sys_user.role: alice ADMIN / bob USER  ← 旧列原值不变
=== 6. rollback again ===          backup rows=2、live rows=1（幂等）
```

结论：V25 在真实 MySQL 的 `sys_user`/`sys_role`/外键上可执行、可重跑；回滚只删"回填的那批"，
备份表可用于原样恢复；旧列未被触碰。

### 4.3 发布环境建议的核对步骤（未在本机执行，因为无法连开发库）

1. 启动后看 Flyway 日志：`Migrating schema ... to version 25 - user role backfill`，并确认
   `flyway_schema_history` 里 V25 成功。
2. `SELECT COUNT(*) FROM sys_user_role;` 应 ≥ 用户数；逐人 `SELECT u.username, r.code FROM …`
   与 `sys_user.role` 对照（设计 §6 验收第 1 条：6 个用户各 1 行且一致）。
3. 日志中不应出现 `角色一致性校验` 的 WARN；若出现，按其列出的用户人工补关联行（不要靠重启"修"）。
4. 回滚演练（测试库）：跑回滚脚本 → 确认 `sys_user_role_backup_v25` 有行、`sys_user_role` 只剩手工行、
   `sys_user.role` 未变 → 再跑一次 V25 应恢复原状。

---

## 5. 决策记录

- **R-a `RoleService` 落在 `permission` 包**：读侧属于授权域，`auth` 只管令牌/会话；依赖方向
  `auth → permission`，不成环。——代价：与 `PermissionService` 同包但职责是"身份"而非"权限"，
  靠类注释说明。
- **R-b 规范构造器只收集合，另留 String 单值重载**：既满足"不能构造不一致的一对"，又让 20+ 个
  既有测试与 31 个展示文件零改动。——代价：两个 6 参构造器让裸 `null` 第 4 参需强转（已注释）。
- **R-c R20 的"空集合回退旧列"放在构造方（登录）而不是 `role()` 内部**：`SessionUser` 不持有第二个
  事实来源，派生规则只有一份；——代价：`role()` 本身不再知道"旧值"，依赖调用方正确构造。
- **R-d `grantedTo(String)` 委托给集合版本，SQL 收进私有 `grantedForRole`**：单值/多角色只有一条
  判定与查询路径；——代价：单值调用多一层 `Set.of` 包装，可忽略。
- **R-e `PermissionGuard` 保持精确 `ADMIN`、`AdminGuard` 保持大小写不敏感**：两者都是迁移前的
  原样口径，不动就最安全。——代价：两处口径不同（有注释说明分工，避免后人"统一"时改错方向）。
- **R-f `/me` 无条件补 `roles` 键**：前端 `includes()` 不会因 null 崩；——代价：对"老会话替身"
  也会补一个单元素数组（与真实语义一致）。
- **R-g 双写 `sys_user_role`（§1.11）**：不做就是静默的权限回收失效；——代价：显式改角色会替换
  该用户的手工多角色分配（与列表页单选语义一致；多角色管理界面属于后续批次）。
- **R-h Copilot 提案前置校验改集合**：它也是判权点；——代价：无（行为对单角色用户不变）。
- **R-i `TenantScope.isAdmin()` 与 `ScannerBusinessClient` 仍读 `role()`**：它们靠派生主角色即可得到
  正确结论（含 ADMIN 取 ADMIN），改它们对行为无增益。——代价：多角色语义在这两处是"间接"生效，
  依赖 `primaryRole` 的规则。
- **R-j 不建 worktree、直接在 `master` 工作区施工**：委派方要求就地施工且报告路径在仓库内。——代价：
  没有隔离分支，回滚靠 revert 而非丢弃分支。
- **R-k 保留 `String.valueOf(null)` → 字面量 `"null"` 的旧行为**：令牌里的 `role` 声明一直这么写，
  改它会改变同一账号在 `role`/`roles` 上的答案。——代价：脏数据下 `roles` 里可能出现 `"null"` 字符串。

---

## 6. 担忧与后续

1. **用户管理写路径仍是单角色语义**（本次已双写，但 `DELETE` 后 `INSERT` 会覆盖手工多角色）。
   下一步应做真正的角色分配界面（多选/多行），届时把 `replaceUserRole` 换成"增量增删"。
2. **改动角色后旧令牌不失效**：这是既有设计（令牌内带 claim，不逐请求回查）。本次迁移把
   "重新登录后生效"变成"以关联表为准"，但**未登录期间**的旧令牌仍按旧角色放行。若要收紧，
   需要在批次 3/4 引入 token 版本或短 TTL，这是独立议题。
3. **回滚脚本按"当前 `sys_user.role`"反推删除范围**：若回填后有人改过旧列，反推可能圈错行
   （备份表是兜底）。运行手册应要求：先停服务、先确认备份表内容，再执行删除。
4. **Flyway 未在真实开发库/客户库上跑过**（本机无网络拉 8.0 镜像，只在 8.4 上实测）：按 §4.3
   在发布前补一次 staging 演练；`INSERT IGNORE` 的联表回填对 8.0 语法完全兼容，风险主要在数据分布
   （例如 `sys_user.role` 里出现 `sys_role.code` 没有的值 → 该用户不会被回填，随后会被启动校验 WARN 出来）。
5. **4 个 skipped 中包含唯一会跑真库迁移的 Testcontainers 用例**：自动化覆盖面因此仍是"静态断言 +
   手工实测"，不是"每次 CI 都验证 SQL"。若 CI 有 Docker，可让该用例常开（本次未改测试基建）。
6. **`roles` 声明进入 JWT**：令牌略大（几个角色），且下游若有用例/网关做"未知 claim 报错"需同步；
   本仓库的解析端已对未知/畸形声明做了容错。
7. **启动一致性校验每次启动会多一条查询**（`sys_user` 左连两张表，用户数量级几十）；
   只在校验时执行一次，不影响请求路径。
8. **前端未动**（`web/` 零改动）：旧前端忽略 `roles` 字段，行为不变；新前端接入属于批次 3。

---

## 7. 回滚步骤（数据 + 代码，摘自设计 §5 并落到本次实现）

1. 数据处理：停服务 → 执行 `spring-api/src/main/resources/db/rollback/V25__user_role_backfill.rollback.sql`
   （先备份再删回填行；备份表 `sys_user_role_backup_v25`）。
2. 代码处理（按需）：`RoleService.rolesOf()` 改回 `Set.of(user.role)` 即可让读侧退回单字段；
   `SessionUser.role` 始终保留，31 个展示文件无需回滚。
3. 若要回到"完全未迁移"的形态，再 revert 本批提交（`V25` 脚本与回滚脚本一并移除），
   数据层已由第 1 步清空回填行。
