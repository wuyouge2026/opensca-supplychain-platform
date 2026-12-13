# C5 前端实施报告：管理身份从 `role` 单值迁到 `roles` 集合

日期：2026-12-13
范围：`web/`（后端未改一行）
依据：`docs/superpowers/specs/2026-12-13-rbac-migration-design.md`（裁决 R20–R24）

---

## 0. 结论

- `isAdmin` 全前端只有一个来源：`roles.includes('ADMIN')`，`roles` 缺失时才回退单值 `role`。
- 判定集中到**一个纯模块** `web/src/access/identity.ts`；`usePermissions` 在同一份推导上
  暴露 `roles` / `isAdmin`（R24 明文要求的那两个字段）。
- 后端已合并的 `/api/auth/me` 形状（`role` 主 + `roles` 集合 + `permissions` 并集）被完整消费；
  登录路径同时把集合写入会话缓存，刷新后不再需要靠主角色猜。
- 13 个站点改为集合判定，8 个站点逐一核对后**保留原语义**（它们要么不是当前用户的角色，
  要么只是展示/数据字段），理由见第 3 节表格。
- 门禁：typecheck ✅ / eslint ✅（0 error）/ vitest **51 文件 417 用例全过**（基线 381）/ build ✅。

---

## 1. 新增与修改

| 文件 | 变更 |
|---|---|
| `web/src/access/identity.ts` | **新增**。`rolesOf` / `isAdminOf` / `storedIdentity` / `isAdminFromStoredIdentity`，全前端唯一判定入口 |
| `web/src/hooks/usePermissions.js` | 扩展：暴露 `roles`、`isAdmin`；`roles` 先用会话缓存初始化，`/me` 回来后覆盖 |
| `web/src/components/Layout.jsx` | 平台管理分区过滤改集合判定 |
| `web/src/components/CustomerGate.jsx` | 客户门豁免改集合判定 |
| `web/src/components/CustomerSwitcher.jsx` | 「全部客户」选项改集合判定 |
| `web/src/pages/SelectCustomer.jsx` | 「全部客户视角」按钮改集合判定 |
| `web/src/pages/CustomerCenter.jsx` | 删除客户按钮改集合判定 |
| `web/src/pages/CustomerDetail.jsx` | 发起管理评估按钮改集合判定 |
| `web/src/pages/ScanDetail.jsx` | 关联到项目按钮改集合判定 |
| `web/src/pages/RiskDetail.jsx` | VEX 编辑改 `usePermissions().isAdmin`（原读 localStorage 裸判 `role === 'ADMIN'`） |
| `web/src/pages/Login.jsx` | 会话缓存同时写入 `roles`（旧响应由 `rolesOf` 落成集合） |
| `web/src/pages/RolePermissions.jsx` | 仅注释：`sys_user.role` → `sys_role.code`（行为未变） |
| `web/src/types/user.ts` | `User`、`LoginResponse` 增加可选 `roles` |

---

## 2. `usePermissions` 的变更（R24）

```js
// 之前：{ permissions, loading, has }
// 现在：{ permissions, roles, isAdmin, loading, has }
```

1. **`roles` 的初值来自登录时写下的会话缓存**（`rolesOf(storedIdentity())`），`/auth/me`
   返回后以服务端集合覆盖。这样导航栏不会"先按无角色渲染、再跳成管理员"，也不会出现
   管理入口先消失再出现的闪烁；权威性没有损失——`/me` 读的就是同一个 JWT 的 `roles` 声明。
2. **`isAdmin = roles.includes(ADMIN_ROLE)`**，常量来自 `access/identity`。hook 里不再出现
   任何对 `role` 的比较。
3. **`has()` 仍然 fail-closed**：`loading` 或 `/me` 失败一律 `false`（既有行为不变）。
   `/me` 失败时**动作权限清空、身份保留缓存**：一次网络抖动不该把管理员踢出管理菜单，
   也不该让普通用户因为一个失败请求看起来像管理员；真正的边界在后端。
4. 集合为空数组时**不回退**单值 `role`（"后端明确说没有任何角色" ≠ "旧响应缺字段"）。

---

## 3. 逐站点裁决（file:line · 保护什么 · 选项 · 理由）

> 选项含义：**(a)** 按集合推出 `isAdmin` 后继续当管理员检查用；**(b)** 语义与"当前用户
> 是不是管理员"无关或只是展示，保持原样并说明为什么改不得。

| # | 站点 | 实际保护什么 | 选项 | 处置与理由 |
|---|---|---|---|---|
| 1 | `web/src/access/identity.ts:1-104`（新增） | —— | (a) | 新增唯一判定入口。13 处各自判断必然漂移，集中到一处后 hook 与同步站点共用同一份推导 |
| 2 | `web/src/hooks/usePermissions.js:31-40,95-101` | 当前用户身份（roles/isAdmin）与动作权限 | (a) | R24 明文要求；`/me` 同时下发 `roles`/`permissions`，`isAdmin` 只由集合推导 |
| 3 | `web/src/components/Layout.jsx:141-144` + `:265` | **平台管理分区**（AI 大模型配置 / 审计中心 / 系统设置 / 角色权限）总体显隐 | (a) | 这 4 个入口在后端是 `AuthInterceptor.ADMIN_ENDPOINTS` 前缀规则（`/api/audit`、`/api/settings`、`/api/users`、`/api/system/permissions`）与 `AdminGuard`，**不是** `@RequirePermission` 动作权限码。用 `audit:view` / `user:manage` 判定会让"被授予该码的 USER"看到点下去必然 403 的入口——正是 R3 要避免的"界面允许、后端拒绝" |
| 4 | `web/src/components/Layout.jsx:297` | 用户区角色 Chip 的文案（管理员 / 用户） | (b) | 纯展示。R20 明确 `role` 降级为**展示字段**，这里正是它该出现的位置；`isAdmin` 只决定"管理员"这个标签，不决定任何入口 |
| 5 | `web/src/components/CustomerGate.jsx:23` | **客户范围门**：业务用户必须先选客户才能进业务页；ADMIN 保留"全部客户"总览（跨租户视野） | (a) 按客户范围语义 | 这是 tenant-scope 豁免，不是权限码能覆盖的东西（无对应码）。路由门必须**同步**出结论：若改成等 `/me`，管理员会在响应回来前被踢到选客户页（或需要先按缓存渲染，等于又回到同步判定）。故读登录缓存 |
| 6 | `web/src/components/CustomerSwitcher.jsx:22`（用于 `:67`） | 顶栏「全部客户」选项：切到租户全量视角（跨客户数据） | (a) 按客户范围语义 | 与 #5 同源：切"全部客户"就是看所有客户的数据，属于 customer scope；后端仍按租户过滤 |
| 7 | `web/src/pages/SelectCustomer.jsx:50`（用于 `:140`） | 「全部客户视角」按钮：不选客户直接进工作台 | (a) 按客户范围语义 | 同 #5/#6，是门户页上的同一个范围豁免 |
| 8 | `web/src/pages/CustomerCenter.jsx:44`（用于 `:131`） | 客户列表「删除」按钮（不可逆，需清理激活上下文；后端另有引用保护） | (a) | 管理侧写操作，后端限管理员；无对应动作权限码（`project:delete` 是项目域，不是客户域），故按集合判 |
| 9 | `web/src/pages/CustomerDetail.jsx:45`（用于 `:261`） | 「发起管理评估」（客户级写入口，`scope=CUSTOMER`） | (a) | 同上：管理侧写入口，后端 `AdminGuard`/租户管理校验；无动作权限码 |
| 10 | `web/src/pages/ScanDetail.jsx:61`（用于 `:195`） | 「关联到项目」：扫描完成后的事后归档（改写归属） | (a) | 后端限管理员，无动作权限码。注意它与 `scan:cancel`/`scan:create` 不是同一件事，不能借用 |
| 11 | `web/src/pages/RiskDetail.jsx:116`（用于 `:376,379,390,409`） | VEX 可利用性声明编辑（会写审计） | (a) | 后端只放 ADMIN（`AdminGuard`），没有动作权限码，所以只能按集合判；改为消费 hook 的 `isAdmin`，不再读 localStorage，也不再裸判 `role === 'ADMIN'` |
| 12 | `web/src/pages/Login.jsx:36-45` | 写会话缓存（刷新后同步判定的唯一来源） | (a) | 现在同时写 `roles`；旧后端只回单值 `role` 时用 `rolesOf` 落成集合（写空集合会让"集合优先"的回退规则失效） |
| 13 | `web/src/types/user.ts:7-11,24-31` | 类型定义 | (a) | `role` 标注"仅展示"、新增可选 `roles` 并注明回退规则 |
| 14 | `web/src/pages/SystemSetting.jsx:34`、`:232`、`:299`、`:727` | **被管理用户**的角色：新建用户表单默认值、`createUser` 载荷、用户列表展示 | (b) | 这是用户在系统里的角色**数据**，不是当前会话的权限判定。`sys_user.role` 仍是建档字段（后端 V25 后再由 `sys_user_role` 决定实际生效身份），前端照旧提交 `role` |
| 15 | `web/src/pages/capability/KnowledgePage.jsx:111,116,117` | 情报源的**类型**：`collect` / `query` / `enrich` | (b) | 同名字段，与用户角色毫无关系（漏洞情报源的采集方式分类），改动即错误 |
| 16 | `web/src/pages/RolePermissions.jsx:34-38,70,100,122,185-186` | 角色**码**作为权限矩阵的列（ADMIN 只读 / USER 可编辑） | (b) | 本页就是 RBAC 管理界面：它编辑的是"角色 → 权限"，不是"我是不是管理员"。入口显隐由 Layout 平台管理分区（#3）负责。仅更新注释到 `sys_role.code` |
| 17 | `web/src/components/CopilotDrawer.jsx:394,570-571,616,628,664,902` | 对话消息的 `role`（`user`/`assistant`）与 ARIA `role="region"` | (b) | 与用户身份无关的第三个同名字段 |
| 18 | `web/src/api/client.js:1176` | 注释里的 `{role, content}`（对话历史结构） | (b) | 注释，且指的是消息角色 |
| 19 | `web/src/pages/ChangePassword.jsx:49-55` | 读缓存 user 清除 `mustChangePassword` | (b) | 不读角色字段；改密后重写同一份缓存，不需要感知 `roles` |
| 20 | `web/src/pages/RiskDetail.jsx:152` | 读缓存 `username` 作为复核人默认值 | (b) | 展示/请求体数据，不判权 |
| 21 | `web/src/pages/Login.jsx:34`（`role` 字段本身） | 主角色写入缓存 | (b) | 保留写入（旧前端/网关兼容 + Chip 展示），但**没有任何判定读取它**；判定走同一条记录里的 `roles` |

**统计：21 个站点中 13 处改为集合判定（含新增模块与类型），8 处核对后保留原语义。**

### 已知列表之外的文件

任务给的 13 个文件全部核实命中。搜索还发现：

- `web/src/access/identity.ts`（新增）
- `web/src/access/roles.ts` —— **早期骨架留下的静态「角色 → 权限」映射表**（`Roles`，键是
  小写 `admin`/`auditor`/`analyst`/`viewer`，**当前没有任何调用方**）。本轮**未改动**它：它不读
  当前用户、不参与任何判定，删它属于独立清理。也正因为它占着 `roles.ts` 这个名字，本轮的
  身份判定模块取名 `identity.ts`，避免把"静态权限矩阵"和"当前用户身份"混在一个文件里
- `web/src/types/user.ts` —— `role` 类型定义（已加 `roles`）
- `web/src/api/client.js:1176` —— 注释里的消息角色
- `web/src/pages/ChangePassword.jsx:49` —— 读会话缓存但不是角色判定
- `web/src/components/navGroups.jsx:123` —— `adminOnly: true`（无 `role` 字面量，是 Layout 的过滤标记）
- 测试夹具：`SystemSetting.test.jsx`（用户列表数据）、`capability.subpages.test.jsx`（`source.role`）、`CopilotDrawer.test.jsx` / `CopilotActionCard.test.jsx`（消息角色）

`CopilotDrawer.jsx` 虽在列表里，但**没有任何用户角色判定**（全是消息角色与 ARIA），故未改。

---

## 4. 测试

### 新增

`web/src/test/rbac.roles.test.jsx`（18 例）——本轮迁移的核心契约：

- **纯函数**：缺失/非法身份 → 无角色；只有单值 `role` → 回退；有 `roles` 时单值不再参与；
  `roles: []` **不回退**；去重/去空白/大小写归一；`roles` 非数组按缺失处理。
- **hook**：`['USER']` → `isAdmin=false`；`['USER','ADMIN']` → `true`（**迁移新增的能力**）；
  旧后端只有 `role='ADMIN'` → `true`；`role='ADMIN'` + `roles=['USER']` → **false**（不许裸判）；
  加载中 `has()=false` 即使缓存是 ADMIN；`/me` 失败保留身份；`/me` 成功覆盖缓存。
- **Layout**：`['USER']` 无平台管理入口；`['USER','ADMIN']` 可见；只有 `role` 的旧响应可见；
  只有集合、没有 `role` 也能判定；`role='ADMIN'`+`roles=['USER']` 不得出现管理入口。

> 装配：只把 `api/client` 的 `fetchCurrentUser` 换成可控替身（`importOriginal` 部分 mock），
> 其余导出保持真实，因此 Layout 的整棵子树照常渲染。

### 更新的既有用例

| 文件 | 变化 |
|---|---|
| `components/CustomerGate.test.jsx` | 夹具从 `'ADMIN'` 字符串改成用户对象；新增「双角色放行」「集合只有 USER 仍拦截」，并删掉依赖单值的写法 |
| `components/CustomerSwitcher.test.jsx` | 新增 4 例：「全部客户」选项按集合显隐（无缓存 / 旧单值 / 双角色 / 集合只有 USER） |
| `pages/SelectCustomer.test.jsx` | `setUser` 改收对象；新增「双角色显示」「集合只有 USER 不显示」 |
| `test/CustomerPages.test.jsx` | 新增「双角色可删客户」「集合只有 USER 不可删」「集合只有 USER 无管理评估入口」 |
| `test/permissions.test.jsx` | 新增 VEX 4 例（双角色可编辑 / 仅 USER 只读 / 旧单值可编辑 / 集合只有 USER 只读） |
| `test/Login.test.jsx` | 新增 2 例：登录响应带 `roles` 时原样入缓存；只回单值 `role` 时也落成集合 |
| `test/Layout.roles.test.jsx`、`test/Layout.nav.test.jsx` | 夹具改 `{role, roles}`，保留一例"只有单值 role"的降级契约 |

页面测试里的 `usePermissions`：`ProjectCenter.test.jsx` / `RemediationDrafts.test.jsx` 既有的
`vi.mock('../hooks/usePermissions')` 写法保持不变（这两页本轮未改判定）；本轮新增 hook 消费的
`RiskDetail` 在 `permissions.test.jsx` 里走**真实 hook + mock 的 `/auth/me`**，以便同时覆盖
"集合 → isAdmin → 控件状态"整条链。

### 一个刻意的取舍

`『双角色 USER+ADMIN 可见』` 类用例的夹具**只给 `roles`、不给 `role`**：若同时给
`role='ADMIN'`，旧代码也能通过，用例就证明不了"集合被消费"。这是本轮唯一能让这些断言
在改动前必然失败的做法（已实际观测到失败，见下）。

---

## 5. 门禁输出

```
$ npm run typecheck
> tsc --noEmit
（无输出，退出码 0）

$ npx eslint src
✖ 10 problems (0 errors, 10 warnings)   # 全部是既有的 react-hooks/exhaustive-deps 警告，本轮未新增

$ npx vitest run
 Test Files  51 passed (51)
      Tests  417 passed (417)
   Duration  95.49s
# 基线：50 文件 / 381 用例 → 本轮 +1 文件 / +36 用例，0 失败

$ npm run build
✓ 12699 modules transformed.
✓ built in 24.89s
（仅有既有的 chunk > 700kB 提示）
```

改动前定向跑新用例时的失败证据（RED）：

```
FAIL src/components/CustomerGate.test.jsx > 集合只有 USER、单值 role=ADMIN：仍拦截（不裸判 role）
FAIL src/pages/SelectCustomer.test.jsx > 集合只有 USER…不显示"全部客户视角"
FAIL src/test/CustomerPages.test.jsx > 删除按钮（集合只有 USER…）不可见
FAIL src/test/permissions.test.jsx > RiskDetail · VEX … 仅 USER 角色：VEX 只读
 Test Files  5 failed (5)      Tests  9 failed | 41 passed
```

---

## 6. 裁决（Rulings）

**R-F1：同步判定走 `access/identity.ts`，而不是全部改成 `usePermissions()`。**
- 事实：`roles` 来自 JWT 的 `roles` 声明，`/auth/me` 读的是同一个令牌，**两者权威性相同**；
  hook 除了多一次网络往返，不会让前端"更知道"用户的角色。
- 代价：`CustomerGate` 放在路由层、每次导航都重新挂载，接 hook 等于每次切页多一次 `/me`，
  且要么等网络（管理员被踢到选客户页）要么先按缓存渲染（等于还是同步判定）。
- 为什么仍然扩展 hook：R24 要求 `roles`/`isAdmin` 从 hook 暴露，且需要权限码的页面本来就要它
  （`RiskDetail` 已消费）。集中化目标由纯模块 + hook 共同达成：**全仓库只有 `access/identity.ts`
  一处出现 `'ADMIN'` 字面量比较**。
- 若判断有误的代价：如果评审坚持"所有站点一律走 hook"，改动是机械的（每处加 import +
  在 `Layout.nav/Layout.roles/CustomerGate/CustomerSwitcher/SelectCustomer/CustomerPages`
  六个测试文件里 mock hook），不牵涉语义变化。

**R-F2：集合为空数组时不回退单值 `role`。**
- 代价：若将来后端在"用户确实没有任何角色"时下发 `roles: []` 而同时又留着旧的 `role='ADMIN'`，
  该用户会看不到管理入口。当前后端保证 `roles` 与 `role` 同源派生（`AuthController.rolesOf`），
  不会出现这种组合；按"集合是事实源"处理更安全。

**R-F3：`/me` 失败时保留缓存身份，只清空动作权限。**
- 代价：若 `/me` 因"令牌被吊销"而失败，界面会短暂保留管理菜单（后端每个管理端点仍会 403）。
  反过来（清空身份）会让一次网络抖动把管理员变成普通用户，更难自查。取前者。

---

## 7. 顾虑 / 后续

1. **旧会话缓存不会自愈**：本次发布前登录过的浏览器，`user` 里只有 `role`。靠回退规则工作
   （且后端主角色是"含 ADMIN 取 ADMIN"，双角色用户也判得对），但缓存要等重新登录才会带上
   `roles`。可选后续：`App` 启动时 `verifySession()` 拿到 `/me` 后把 `roles` 回写缓存
   （本轮未做，避免把鉴权引导逻辑和身份缓存耦合）。
2. **`SystemSetting` 建用户仍只提交 `role`**：后端 V25 之后实际生效的身份是
   `sys_user_role` 关联集合。如果产品上希望"新建用户即可分配多角色"，需要后端在
   `POST /api/system/users` 接受 `roles`——**属于后端改动，本轮未做，按约定报告**。
3. **客户范围长期不该由角色推断**：`CustomerGate/CustomerSwitcher/SelectCustomer` 现在的
   语义是"ADMIN 可看全部客户"，本质是数据范围，不是角色。更正确的形状是后端下发
   "当前用户可见的客户集合/是否允许全量视角"，前端不再推。当前没有该字段，故沿用既有语义。
4. **`has()` 的覆盖面仍不完整**（既有事实，非本轮引入）：除风险复核/复测、发起扫描、
   整改草稿外，其余动作被回收后界面仍显示入口，点击由服务端 403。
5. 未触碰后端任何文件；也未修改 `navGroups.jsx` 的 `adminOnly` 结构（仍是分区级标记，
   过滤逻辑改为集合判定）。

---

## 8. 验收对照（设计文档第 6 节）

| 验收项 | 前端侧证据 |
|---|---|
| 双角色用户（USER+ADMIN）能进 ADMIN 端点，`/me` 返回 `roles` 含两者 | `rbac.roles.test.jsx`「双角色 USER+ADMIN：isAdmin 为 true」+ Layout/客户门/删客户/管理评估/VEX 各 1 例 |
| 前端：USER 看不到管理菜单；ADMIN 看得到 | `Layout.roles.test.jsx` + `rbac.roles.test.jsx` Layout 4 例 |
| `sys_user.role` 与 `sys_user_role` 不一致时 WARN | 后端职责（已合并），前端不涉及 |
| 回退：`isAdmin` 回退为 `role === 'ADMIN'` | `rolesOf` 的 fallback 分支 + 每个消费点各 1 例「只有单值 role」用例 |
