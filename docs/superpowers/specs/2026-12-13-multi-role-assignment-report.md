# C5 收尾：用户管理多角色分配实施报告

日期：2026-12-14
范围：`spring-api/` 用户管理、`web/` 系统设置用户管理
依据：`docs/superpowers/specs/2026-12-13-rbac-migration-design.md`（R20–R24）、
`docs/superpowers/specs/2026-12-13-rbac-frontend-report.md`

---

## 0. 结论

- **后端全量**：`481 run / 0 failures / 0 errors / 4 skipped`（基线 468，新增 13）。
- **前端全量**：`typecheck` 通过；`eslint src` **0 error**（10 条既有 warning，均不在本次文件）；
  `vitest` **51 文件 / 421 passed**（基线 417，新增 4）；`build` 通过。
- 显式传 `roles` 时它是权威来源；不传时 `role` 单值仍可用。`sys_user_role` 是判权来源，
  `sys_user.role` 同步为主角色但只用于展示（R20）。
- P1–P5 全部落地并按条测试覆盖；P2 是纵深防御，见 §3。

## 1. 逐项改动

| # | 要求 | 落点 |
|---|---|---|
| 1 | 两个请求 record 增加可选 `List<String> roles`；存在时权威、缺失回退 `role` | `UserAdminController.java:75-88`；服务层 `UserAdminService.java:165-166`（create）、`:226-229`（update） |
| 2 | 新 `create(..., List<String> roles)` / `update(id, displayName, role, roles, enabled, password)`，旧签名保留为委托重载 | `UserAdminService.java:145-149`、`:159-186`；`:198-202`、`:214-271` |
| 3 | `normalizeRoles(List) -> Set`：trim、`Locale.ROOT` 大写、白名单、去重、保留首次出现顺序 | `UserAdminService.java:348-378`（`LinkedHashSet`） |
| 4 | `@Transactional saveRoles(userId, Set)`：先删该用户关联行再插入新集合 | `UserAdminService.java:273-285` |
| 5 | `sys_user.role` 保持为主角色（含 ADMIN→ADMIN，否则第一个其他，空→USER），与关联表同源 | `UserAdminService.java:380-389`；create 写入 `:177`，update 写入 `:237-239` |
| 6 | 返回的用户 map 同时含 `roles` 数组与 `role` | `UserAdminService.java:75-98`（列表批量读关联表，关联表为空回退旧列）；`rolesOf(id)` 供审计 `:129-132` |
| 7 | 前端多选角色、列表 chips、编辑弹窗预勾选、自己行禁用+提示 | `SystemSetting.jsx:39-47`（角色工具函数）、`:357-368`（卡片 chips）、`:276-299`（保存角色）、`:798-811`（弹窗行 chips+提示）、`:821`（自己行按钮禁用）、`:858-878`（新建多选）、`:896-947`（编辑角色弹窗） |
| 8 | `client.js` 的 create/update 发送 `roles` | `web/src/api/client.js:1391-1414`（显式转发 `roles` 数组并写清契约；旧 `role` 仍透传） |
| 9 | P2/P3/P4 拒绝展示为可读错误 | `SystemSetting.jsx:293-295`（原样展示后端消息）；`:246-249`、`:282-285` 前端同口径预检 |

### 后端行为细节

- `create`：`roles != null` → `normalizeRoles`；否则 `Set.of(normalizeRole(role))`。
  `sys_user.role` 写主角色，`saveRoles` 写全部关联行。
- `update`：`roles != null` → 整组替换；只有 `role != null` → 单角色替换（旧语义）；
  两者都为 null → 不碰角色。`roles` 存在时忽略 `role`（新字段权威）。
- `list`：主查询不变，另做一次批量 `SELECT ur.user_id, r.code ... ORDER BY ur.user_id, r.code`
  （避免 N+1），按用户挂 `roles`；关联表无行时回退 `sys_user.role`，与登录侧 R20 兜底同口径。
- `normalizeRole` 同时改为 `Locale.ROOT`，与 `normalizeRoles` 一致。

## 2. P1–P5 的落点

| 保护 | 实现 | 测试 |
|---|---|---|
| **P1** 不能改自己的角色/启用状态（含 `roles`） | `UserAdminService.java:220-225`：`self && (role != null \|\| roles != null \|\| enabled != null)` → 400 | `UserAdminServiceTest.update_不能通过角色集合修改自己的角色`、既有 `update_不能修改自己的角色或启用状态`；前端 `SystemSetting.test.jsx`「自己的行角色控件禁用，并显示可见提示」 |
| **P2** 不得失去最后一个启用 ADMIN | `UserAdminService.java:252-262`：仅当目标**当前是启用 ADMIN**，且本次会移除 ADMIN 或 `enabled=false` 时，`countOtherEnabledAdmins(id)` 为 0 → 400「必须至少保留一个启用状态的管理员；请先任命另一位管理员再操作」。计数读 `sys_user_role`+`sys_role`（`:302-313`），不读旧列 | `update_角色集合移除最后启用管理员_拒绝并提示先任命管理员`、`update_移除管理员但还有其他启用管理员_允许`、既有 `update_不能让最后一个启用管理员停用或降权` |
| **P3** 显式空 `roles` 是 400 | `UserAdminService.java:42-43`（统一文案）、`:353-356`、`:374-376`；create/update 都在写库前抛错，不会静默回退 USER | `update_显式空角色列表是拒绝而不是回退USER`、`create_显式空角色列表是拒绝`；前端 `handleSaveRoles`/`handleCreateUser` 预检，编辑弹窗保留后端原文 |
| **P4** 未知角色码 400 并列出允许值 | `UserAdminService.java:369-373`：「未知角色: X；允许的角色：ADMIN、USER」 | `update_未知角色码拒绝并列出允许值` |
| **P5** 审计含角色前后值 | `UserAdminController.java:47-52`（create：`rolesBefore=[]`、`rolesAfter`）、`:61-70`（update：先 `rolesOf(id)` 再更新，记录 before/after）；更新前后值只差一次读取，after 以服务端返回为准 | `UserAdminControllerTest`（create/update 两条，纯 Mockito 捕获 audit detail）；前端角色变更后刷新列表 |

## 3. 为什么 P2 是纵深防御而不是今天的可达 bug

P1 禁止任何管理员修改**自己**的角色或启用状态；而 `update` 入口由 `AdminGuard.requireAdmin()`
约束，所以能发起更新的主体本身必然是一个**启用中的 ADMIN**。若目标是别人，无论怎么降权/停用，
操作者本人仍是启用 ADMIN，`countOtherEnabledAdmins(id) >= 1`，P2 的拒绝分支在顺序调用中不可达。

P2 因此防的是 P1 之外/之后的风险：

1. **P1 回归或旁路**：将来若有人放宽自改限制、增加批量接口或在服务层直接调用 `update`，
   P2 仍能兜住“系统最后一个管理员被摘掉”。
2. **代码路径差异**：P1 只看“self”，对脚本/运维工具、迁移脚本或未来非 HTTP 调用不成立；
   P2 看的是“系统不变式”，与调用者身份无关。
3. **数据不一致**：`sys_user.role` 与 `sys_user_role` 漂移时，P2 以关联表计数（与判权同源），
   不会像旧实现那样把“展示字段是 ADMIN、实际关联为空”误当成还有管理员。

**残余风险（已知）**：P2 的计数与更新不是同一把锁。两个启用管理员在**并发**事务中互相降权时，
各自都可能读到“对方还是 ADMIN”（未提交的更新不可见），从而同时通过检查，最终 0 管理员。
本次未引入 `SELECT ... FOR UPDATE`/串行化，因为顺序路径已由 P1 覆盖，且平台用户管理是低频操作；
若要把 P2 提升为强不变式，应在同一事务内对 `sys_user` 的管理员行加锁或使用唯一哨兵行。

## 4. 测试

### 新增/扩展的后端用例（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文）

`UserAdminServiceTest` 由 9 条扩到 20 条，新增覆盖：

- `create_多角色_全部写关联表且主角色取ADMIN`
- `update_角色集合整体替换关联表并同步主角色`
- `create_没有roles时回退到单值role`
- `create_角色集合去空格大写并去重`
- `update_不能通过角色集合修改自己的角色`（P1）
- `update_角色集合移除最后启用管理员_拒绝并提示先任命管理员`（P2）
- `update_移除管理员但还有其他启用管理员_允许`（P2 放行）
- `update_显式空角色列表是拒绝而不是回退USER`（P3）
- `create_显式空角色列表是拒绝`（P3）
- `update_未知角色码拒绝并列出允许值`（P4）
- `list_每个用户都带roles数组`

新增 `UserAdminControllerTest` 2 条：create/update 的 audit detail 均含
`rolesBefore` / `rolesAfter`（P5）。

### 新增/调整的前端用例

`SystemSetting.test.jsx` 由 9 条扩到 13 条：

- 新建用户提交 `roles` 数组（默认 `USER`，勾选 `ADMIN` 后提交 `['USER','ADMIN']`）；
- 列表以 chips 展示全部角色（`ADMIN`+`USER`），不只主角色；
- 编辑弹窗预勾选当前角色，取消一项后提交完整数组；
- 自己的行角色按钮禁用并显示可见提示；
- 后端 P2 文案原样展示。

### 命令与结果

后端（`spring-api/`，`JAVA_HOME=D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2`）：

```
mvn -B -ntp test
[INFO] Results:
[WARNING] Tests run: 481, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS
```

前端（`web/`）：

```
npm run typecheck       # tsc --noEmit，通过
npx eslint src          # 0 errors，10 warnings（均为既有文件的 hooks 依赖告警）
npx vitest run          # Test Files 51 passed (51), Tests 421 passed (421)
npm run build           # ✓ built
```

> 注：在 PowerShell 里 Maven/JDK 的 stderr 告警（动态加载 java agent）会让整条命令显示
> `[exit code: 1]`，但 Maven 自身输出为 `BUILD SUCCESS`；前端链路同理，以日志中的
> `0 errors` / `421 passed` / `✓ built` 为准。

## 5. 关注点 / 后续

1. **P2 并发**：见 §3 残余风险；当前不是强不变式。
2. **迁移完整性依赖**：`readRolesByUser` 与 `countOtherEnabledAdmins` 都只读关联表；
   若某环境未跑 V25 且用户没有关联行，列表会按 R20 回退旧列，但“最后管理员”计数会把它算成 0，
   可能误拒。启动期 `RoleConsistencyChecker` 的 WARN 是发现这类环境的入口。
3. **审计 before 的时点**：`rolesOf(id)` 与 `update` 是两次读，理论上并发变更会让 `rolesBefore`
   略旧；`rolesAfter` 始终取更新后返回，特权变更仍可还原，但审计不是严格快照。
4. **前端识别“自己”**：登录缓存只有 `username`（没有 id），因此按 `username` 匹配；
   后端用户名全局唯一且 P1 仍是最终权威。若将来允许改用户名，缓存会短暂失配，但不会绕过服务端。
5. **`saveRoles` 的 @Transactional**：从 `create`/`update` 自调用时不经过代理，但外层方法已开事务；
   作为 public 方法被外部调用时注解有效。空集合直接调用会删光关联，调用方必须先过
   `normalizeRoles`（已在 javadoc 标明）。
6. **`role` 与 `roles` 同时提交**：`roles` 静默优先。旧客户端只发 `role` 时行为不变；
   新客户端不应同时发两者，接口文档已注明。

## 控制器修复：P2 的并发竞态（`699bee01`）

实现者自报的 concern 里有一条是真问题，评审后由控制器直接修掉：

**问题**：`countOtherEnabledAdmins` 原本是 `SELECT COUNT(*)`。REPEATABLE READ 下普通读看不到
并发事务未提交的删改，于是两个管理员**同时互相降权**时，各自都读到「除我以外还有 1 个」
而双双通过——提交后启用管理员变成 **0**，系统从此没人能进管理面，只能改库救回来。

**修法**：先 `SELECT ... FOR UPDATE` 锁住全部 ADMIN 关联行，再在内存里统计（不带 `enabled`
条件的行也锁，避免并发停用让锁集合变化产生缝隙）。后到的事务必须等先到者提交，从而看到
真实结果并拒绝。锁范围说明：管理员在几十人量级，整组加锁的代价可接受，换来的是不会锁死系统。

**测试陷阱（值得一提）**：修完后既有用例先报「本该抛却没抛」。原因是 `getById` 内部走
`list(...)`，而 `stubUserRow` 用的是宽匹配 `anyString()`，把 P2 那条加锁查询一起接管了；
同时 `currentRoles` 走 `queryForList` 没有被 stub，导致 `losesAdmin` 根本不成立——**用例是假绿**。
补齐 stub 后还发现 `verify` 默认要求恰好一次，而 `query(String, RowMapper)` 会被调用两次
（list + 加锁查询）。最终改为：捕获全部 SQL、断言其中存在 `FOR UPDATE`，并在「允许」用例里
`verify(atLeastOnce())` 加锁查询被调用——**证明用例真的走到了 P2 分支**。

**端到端验证**（真实库、真实并发两线程）：
```
现有启用管理员数 = 2（admin + probe_admin2）
admin 降 probe_admin2   -> 200
probe_admin2 降 admin   -> 400      ← 被 FOR UPDATE 串行化挡住
并发后启用管理员数 = 1（必须 ≥1）
```
若没有本次修复，两个请求都会 200，结果为 0。

