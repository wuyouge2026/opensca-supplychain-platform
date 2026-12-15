# 客户自助只读门户（客户门户）实现报告（2026-12-15）

## 1. 目标与范围

为供应链安全评估平台增加客户侧登录与只读门户：客户员工用 `CUSTOMER` 角色账号登录后，只能看到
**自己账号所绑定客户**的项目、风险与报告，并可下载该客户的报告；看不到同租户其它客户的数据，
也无法调用任何业务写接口。

改动范围：`spring-api/`（V28 迁移、用户管理客户绑定、门户端点、拦截器硬隔离、报告客户归属下载）
与 `web/`（独立门户页、门户 API、登录/路由/独立最小壳）。未触碰 `web/src/api/client.js`、
`FindingService.java`、`ScanService.java`、`ScanController.java`；未部署/重启容器。

基线：后端 `mvn -B -ntp test` → 616 run / 0 failures / 4 skipped；前端 473 passed / 60 files。
最终：后端 **640 run / 0 failures / 4 skipped**；前端 **483 passed / 62 files**（详见第 8 节）。

---

## 2. 数据库迁移

### 新增：`spring-api/src/main/resources/db/migration/V28__customer_portal.sql`

```sql
ALTER TABLE sys_user ADD COLUMN customer_id BIGINT NULL AFTER tenant_id;
ALTER TABLE sys_user ADD KEY idx_sys_user_customer (customer_id);
ALTER TABLE sys_user ADD CONSTRAINT fk_sys_user_customer
  FOREIGN KEY (customer_id) REFERENCES customer(id) ON DELETE SET NULL;

INSERT IGNORE INTO sys_role (code, name, description)
VALUES ('CUSTOMER', '客户用户', '客户门户只读：仅可查看所绑定客户的项目、风险与报告');

INSERT IGNORE INTO permission (code, name, module, description)
VALUES ('portal:view', '客户门户只读', 'portal', '访问客户门户：查看本客户项目、风险与报告（只读）');

INSERT IGNORE INTO role_permission (role_code, permission, granted_by)
VALUES ('CUSTOMER', 'portal:view', 'migration');
```

要点：
- `sys_user.customer_id` 可空，外键 `ON DELETE SET NULL`：删客户不让用户行悬空；绑定丢失后门户
  按 fail-closed 返回 403，不会退化成"看全部客户"。
- 新增 `CUSTOMER` 角色，只授予 `portal:view` 一个权限点；**不修改 ADMIN/USER 的既有授权**。
- `INSERT IGNORE` 允许脚本在已有部分数据的环境重跑；`sys_role.code` 与 `permission.code` 均唯一。

### 新增回滚：`spring-api/src/main/resources/db/rollback/V28__customer_portal.rollback.sql`

手工执行（Flyway 不自动执行）。顺序：先删 `CUSTOMER` 的 `role_permission` 行与 `portal:view`
权限（外键先子后父），再删 `CUSTOMER` 的 `sys_user_role` 关联与 `sys_role` 行，随后把
`sys_user.role = 'CUSTOMER'` 的旧展示列回退为 `USER`（避免回滚后留下既无权限又被拦截器限制的
死账号），最后删除外键、索引与 `sys_user.customer_id` 列。需保留原绑定/角色时先备份。

---

## 3. 用户管理：客户绑定

改动文件：
- `spring-api/src/main/java/com/opensca/api/system/UserAdminService.java`
- `spring-api/src/main/java/com/opensca/api/system/UserAdminController.java`

接口契约（与原接口兼容，新字段可选）：
- `POST /api/system/users`：`CreateUserRequest` 新增 `customerId`（`Long`），请求体示例：
  `{"username":"cust01","password":"********","displayName":"客户员工","roles":["CUSTOMER"],"customerId":5,"enabled":true}`。
- `PUT /api/system/users/{id}`：`UpdateUserRequest` 新增 `customerId`（`Long`）；`null` 表示本次
  不修改绑定，非空表示改绑到该客户。
- 保留旧构造器/旧服务重载，既有只发 `role`（或 `roles` 不带 `customerId`）的调用零改动。

持久化与校验：
- `create(..., List<String> roles, Long customerId, Boolean enabled)`：在写库前校验
  `SELECT COUNT(*) FROM customer WHERE id = ? AND tenant_id = ?`（`tenant_id` 取自当前管理员
  会话）；不存在/跨租户 → 400「客户不存在或不属于当前租户」。带 `customerId` 时 `INSERT`
  写入 `sys_user.customer_id`；不带时保留原 6 参数 SQL 形状。
- `update(..., List<String> roles, Long customerId, Boolean enabled, String password)`：非空
  `customerId` 时同样校验租户归属并追加 `customer_id = ?`；管理员不能修改自己的客户绑定
  （与"不能修改自己的角色/启用状态"同一条自身保护）。
- `ROLES` 增加 `CUSTOMER`，未知角色提示更新为「允许的角色：ADMIN、USER、CUSTOMER」；多角色
  关联表（`sys_user_role`）写入逻辑不变。
- `list()` 增加 `customer_id` 列与响应字段 `customerId`；用户响应仍不含口令哈希。

---

## 4. 后端门户端点与作用域

新增包 `com.opensca.api.portal`：

### `PortalController`（`/api/portal`，全部端点标注 `@RequirePermission("portal:view")`）

| 方法 | 路径 | 返回/说明 |
|---|---|---|
| GET | `/api/portal/overview` | `{customerId, customerName, projectCount, openFindings:{total,critical,high,medium,low}, reportCount}` |
| GET | `/api/portal/projects` | 绑定客户的项目：`id, name, code, status, openFindings, lastScanAt` |
| GET | `/api/portal/projects/{projectId}/findings?severity=` | 只读风险字段：`id, title, severity, status, componentName, componentVersion`；可选 `severity` 过滤（大小写不敏感） |
| GET | `/api/portal/reports` | `id, name, format, createdAt`（不暴露 `objectKey`） |
| GET | `/api/portal/reports/{id}/download` | 按绑定客户校验归属后读取 MinIO，`Content-Disposition: attachment`（UTF-8 文件名） |

### `PortalService`：客户绑定与 fail-closed 过滤

- **客户只从会话用户推导**：`requireBinding()` 读取当前 `TenantContext` 用户 id，查
  `sys_user.customer_id`，并校验 `customer` 仍属于会话租户；请求参数中没有任何 `customerId`。
  未绑定/用户行不存在/客户已被删或跨租户 → `ForbiddenException`，HTTP 403，消息固定为
  **「当前账号未绑定客户，请联系管理员」**。
- **所有查询双重过滤**：SQL 同时带 `tenant_id` 与 `customer_id`。项目/报告 id 不属于绑定客户
  （或不存在）一律 404（`NotFoundException`），不泄露跨客户资源是否存在。
- **未关闭风险口径**：`LOWER(finding.status) NOT IN ('fixed','false_positive','wont_fix','closed','accepted','resolved')`；
  严重度兼容英文小写与中文标签（critical/极危、high/高危、medium/中危、low/低危）。
- **报告归属链复用**：报告列表直接调用 `ReportService.listReports(null, bindingCustomerId, null)`；
  报告下载新增 `ReportService.getReportForCustomer(id, customerId)` 与
  `openDownloadForCustomer(id, customerId)`，与列表共用 `REPORT_SELECT` 的租户过滤及四条客户链
  （`report.customer_id`、综合报告 `checklist_assessment.customer_id / project.customer_id`、
  技术报告 `scan_task → project.customer_id`）；跨客户报告下载在进入 MinIO 前即 404。
- 只读：门户服务没有任何写操作。

---

## 5. 拦截器：CUSTOMER 角色硬隔离

文件：`spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java`

新增静态包级方法（与 `isAdminAction` 同风格，便于纯 JUnit 测试）：

```java
static boolean isPortalRestricted(Set<String> roles, String path) {
  if (roles == null || !roles.contains("CUSTOMER") || roles.contains("ADMIN")) {
    return false;
  }
  if (path == null) {
    return true; // fail-closed
  }
  return !(path.startsWith("/api/auth/") || path.startsWith("/api/portal/"));
}
```

`preHandle` 在会话校验之后、管理员前缀/动作权限判定之前执行：命中时记录
`WARN 「客户门户账号越权访问: method=... path=... roles=...」` 并返回 **403
「客户门户账号仅可访问客户门户」**。

- 角色集合含 `CUSTOMER` 且不含 `ADMIN`：仅 `/api/auth/**`（登录/me 等）与 `/api/portal/**` 可达；
  `CUSTOMER+USER` 仍受限；`CUSTOMER+ADMIN` 按管理员口径不受此规则限制（与 `isAdmin` 一致）。
- 普通 `USER` / `ADMIN` 行为零变化；`/api/auth/login`、`/api/health` 仍在更早的公开白名单。
- `/api/auth/me` 无需改动：现有响应已同时返回 `roles`（含 `CUSTOMER`）与 `permissions`
  （由 `PermissionService.grantedTo` 读出 `portal:view`），前端据此把该会话识别为门户账号。

---

## 6. 前端改动

### 路由与独立壳

- `web/src/routes/registry.jsx`：懒加载 `Portal` 页面，新增
  `{ path: '/portal', Component: Portal, gate: 'none', nav: false, shell: 'portal' }`。
  因 `nav:false` 不进业务导航，由门户页自身承载（门户账号不渲染业务 Layout）。
- `web/src/App.jsx`：
  - `/portal` 作为顶级路由单独渲染 `PortalRoute`：未登录 → `/login`；非门户账号 → `/`；
    门户账号直接加载门户页。
  - `portalUser = isPortalFromStoredIdentity()` 时，`/*` 不渲染 `Layout` / `CustomerGate`，而是
    重定向 `/portal`；会话校验期间（`authState === 'checking'`）统一显示 `PageLoading`，不提前
    渲染 `Layout`——避免 `CustomerSwitcher` 在门户账号加载时请求 `/customers`（会 403）。
  - `verifySession()` 成功时把 `/me` 身份（含 `roles`）回写 `localStorage.user`，使"仅存 token"
    刷新后也能识别门户账号；`LoginRoute` 已登录时按门户身份跳 `/portal` 或 `/`。
- `web/src/access/identity.ts`：新增 `PORTAL_ROLE`、`isPortalOf(identity)`（`roles` 含 `CUSTOMER`
  且不含 `ADMIN`）与 `isPortalFromStoredIdentity()`，与后端拦截器规则一致。
- `web/src/pages/Login.jsx`：登录成功后门户账号 `navigate('/portal')`，其它账号仍 `navigate('/')`。

### 门户页面与 API

- `web/src/api/portal.js`（独立模块，不改 `api/client.js`）：从 `../sdk/request` 导入 `request`；
  `fetchPortalOverview / fetchPortalProjects / fetchPortalProjectFindings / fetchPortalReports /
  downloadPortalReport / getPortalReportDownloadUrl`。下载用带 `Authorization` 的 blob 请求，
  不把 token 拼进 URL。
- `web/src/pages/Portal.jsx`（MUI v5，只读）：
  - 最小门户壳：品牌 + 「客户门户」+ 客户名 + 退出登录（无业务导航、客户切换器、Copilot）。
  - 汇总卡片：项目数量、未关闭风险（总数 + 极危/高危/中危/低危分项）、报告数量。
  - 项目表：点击「查看风险」展开该项目风险表（标题/严重程度/状态/组件/版本），带严重程度筛选。
  - 报告表：名称/格式/生成时间 + 下载按钮。
  - 加载、错误（展示服务端中文可读消息）、空项目/空报告/空风险状态齐全。
- 未新增 `navGroups` 导航项：门户账号使用独立最小壳，不进入业务 Layout；业务用户（ADMIN/USER）
  也无须看到客户门户入口。

---

## 7. 如何创建客户门户账号（不使用原始 SQL 造数）

由管理员用现有用户管理接口创建（管理员先 `POST /api/auth/login` 取 token）：

```bash
curl -sS -X POST 'http://<host>/api/system/users' \
  -H "Authorization: Bearer <ADMIN_TOKEN>" \
  -H 'Content-Type: application/json' \
  -d '{
    "username": "cust01",
    "password": "<至少8位口令>",
    "displayName": "客户员工",
    "roles": ["CUSTOMER"],
    "customerId": 5,
    "enabled": true
  }'
```

- `roles` 必须包含 `CUSTOMER`；`customerId` 必须是当前管理员租户内已存在的客户 id（否则 400）。
- 若需改绑客户：`PUT /api/system/users/{id}`，请求体带 `"customerId": <新客户id>`（`null` 表示不改）。
- 创建完成后，客户员工用该用户名/口令登录，前端自动进入 `/portal`，接口只调用
  `/api/auth/me` 与 `/api/portal/**`。
- 未绑定 `customerId` 的 `CUSTOMER` 账号登录后调用门户会得到 403
  「当前账号未绑定客户，请联系管理员」，管理员补绑即可。

---

## 8. 验证与测试结果

### 后端（JUnit 5 + Mockito + AssertJ，无 Spring 上下文）

环境：`JAVA_HOME=D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2`，`TMP/TEMP=spring-api/target/tmp`。

命令：`mvn -B -ntp test`

结果：**Tests run: 640, Failures: 0, Errors: 0, Skipped: 4 — BUILD SUCCESS**
（基线 616 + 新增 24；4 skipped 为既有）。

新增/修订测试：
- `config/AuthInterceptorPortalTest`（6）：静态白/黑名单与前缀边界、双角色/管理员不受限、脏输入
  fail-closed；`preHandle` 越权 403 + WARN 日志 + 不查权限、门户路径放行、`/api/auth/me` 放行。
- `portal/PortalServiceTest`（9）：总览汇总、未绑定/客户失效 403、跨客户项目 404、风险只读字段
  与严重度过滤、报告列表只读字段、下载按绑定客户委托、跨客户报告 404。
- `portal/PortalControllerTest`（4）：全部 5 个端点均标注 `portal:view`、委托、下载附件头。
- `system/UserAdminCustomerBindingTest`（5）：CUSTOMER + `customerId` 落库、跨租户绑定拒绝、
  更新绑定、不能改自己绑定、多角色写入。
- 更新 `system/UserAdminControllerTest` 的服务桩匹配新重载（原断言不变）。

### 前端（Vitest + Testing Library；类型检查 + ESLint + Build）

环境：`TMP/TEMP=web/.cache/tmp`。命令：
`npm run typecheck && npx eslint src && npx vitest run && npm run build`

结果：全部通过；**62 passed files / 483 tests passed**（基线 473/60 + 新增 10）。
（最终命令输出见交付说明：typecheck exit 0、eslint exit 0、vitest 483 passed、build exit 0。）

新增/扩展测试：
- `src/test/Portal.test.jsx`（6）：汇总与项目/报告渲染、项目→风险钻取与字段、下载调用
  （报告 id + 文件名）、错误态（未绑定客户消息）、空态、`/portal` 路由注册契约。
- `src/test/App.portal.test.jsx`（2）：App 级门户账号访问 `/portal` 与 `/`：渲染门户、不渲染
  Layout、不调用 `fetchCustomers`（避免加载时 403 业务请求）。
- `src/test/Login.test.jsx`（+2）：`CUSTOMER` 与 `CUSTOMER+USER` 登录跳转 `/portal`。

---

## 9. 已知限制 / 关注点

1. **解绑不支持**：`customerId: null` 在更新接口中表示"不修改"（与其它可选字段一致），无法通过
   API 清空绑定；如需解绑需要后续加显式字段或管理员直接处理。CUSTOMER 账号不绑定时门户返回
   可读 403，不会泄漏数据。
2. **用户管理前端未加客户选择控件**：本次只扩展后端接口；管理员需按第 7 节调用
   `POST/PUT /api/system/users` 传入 `customerId`。若后续在系统设置页加下拉框，可直接使用
   已返回的 `customerId` 字段与现有客户列表接口。
3. **权限矩阵页仍只维护 ADMIN/USER**：`PermissionAdminService` 的 `ROLES` 未包含 CUSTOMER，
   即 `portal:view` 的授予由 V28 迁移固定；若管理员在权限页停用 `portal:view`，门户将按
   fail-closed 403。需要把 CUSTOMER 纳入权限矩阵时可另行扩展，但当前硬隔离仍然生效。
4. **风险口径**：门户"未关闭"采用状态黑名单（fixed/false_positive/wont_fix/closed/accepted/
   resolved）。若业务新增状态码，应同步更新 `PortalService` 中三处 SQL 的状态集合。
5. **报告计数性能**：总览的报告数复用 `ReportService.listReports` 的完整列表再 `.size()`；当前
   报告量小可接受，数据量大后可改为同归属链的 `COUNT(*)` SQL。
6. **跨客户存在性**：门户对不属于绑定客户的项目/报告 id 统一返回 404，符合仓库惯例；对
   "未绑定客户"返回 403 并给出可读中文提示。
7. **迁移/回滚需人工执行**：V28 回滚脚本会删除 CUSTOMER 关联并回退展示角色列，执行前请先备份
   `sys_user` / `sys_user_role` / `role_permission`。
