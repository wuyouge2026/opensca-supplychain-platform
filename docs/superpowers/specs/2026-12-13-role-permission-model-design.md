# 角色动作权限模型设计

日期：2026-12-13
状态：待审批
前置：无（本项目独立）
后续：`2026-12-13-copilot-actions-design.md`（依赖本项目的鉴权能力）

## 1. 意图与原因

起因是“让 AI 通过对话执行平台操作”。但一查代码就暴露了根因：

- 页面上的 `POST /api/findings/{id}/review` **没有任何角色校验**，任何同租户登录用户都能复核
- 系统只有 ADMIN/USER 两种角色，`sys_user_role` 表虽存在但**不参与任何鉴权判断**
- 前端有一套 `permission` 脚手架（`web/src/access/permissions.ts`）但是**死代码**，没有页面引用

也就是说，平台目前**没有“某个角色能做什么”的概念**，只有“是不是管理员”。
在这个基础上加“AI 能代用户执行写操作”，安全边界无法定义——AI 的权限上限
等于“任意登录用户”，即等于没有上限。

**所以先补权限模型，再谈 AI 动作。** 这不是为 AI 才做的：它同时让页面路径
获得真正的操作鉴权（现在没有），这本身是一个独立的安全改进。

## 2. 目标与非目标

**目标**

- 引入「动作级权限」：每个写操作有稳定的权限串（如 `finding:review`）
- 角色与权限可配：管理员在界面上勾选「角色 × 权限」
- **页面路径与 AI 路径使用同一套判定**，不允许一条松一条紧
- 上线零行为变化：初始化数据等于当前实际可做的操作

**非目标**

- 不做字段级/行级权限（客户隔离仍由现有 `CustomerScope` + 租户过滤负责）
- 不迁移身份模型（登录仍按 `sys_user.role`，不改登录流程）
- 不做权限的审批流、时间窗、委托

**反目标**

- 上线后出现“原本能做的操作突然做不了”（除非管理员显式收紧）
- 两条路径判定不一致（页面能改、AI 不能，或反之）
- 权限判定散落在各 Controller 里手写 if

## 3. 约束

| 约束 | 说明 |
|---|---|
| 身份源 | `sys_user.role`（varchar，值 `ADMIN`/`USER`）是登录时的真实来源，**不改**。`sys_role` 表作为角色元数据（名称/描述）供界面展示 |
| 迁移 | Flyway，下一个版本号 **V23**（仓库现有 V1–V22）；回滚脚本放 `db/rollback/V23__role_permission.rollback.sql`（实测惯例：`db/rollback/V<N>__<name>.rollback.sql`） |
| 鉴权落点 | 复用 `AuthInterceptor`（已有 admin 动作清单与租户注入），不新建拦截器链 |
| 多租户 | 权限是全局配置（不按租户区分），与现有 `system_config` 同级 |
| 兼容 | 现有 ADMIN 用户必须保留全部权限 |

## 4. 方案对比

| 方案 | 做法 | 取舍 | 结论 |
|---|---|---|---|
| **A. 角色→权限表 + 注解鉴权** | `permission` / `role_permission` 两表；Controller 方法加 `@RequirePermission`；拦截器统一判定 | 改动集中、可渐进（先给 6 个动作加注解）、界面可配 | **选定** |
| B. 配置文件（YAML/JSON） | 权限映射写死在配置文件，改动需发版 | 实现快；但管理员无法自助调整，与“可配”目标冲突 | 否决 |
| C. 迁移到 `sys_role` + `sys_user_role` 标准 RBAC | 以 `sys_user_role` 为唯一身份来源，废弃 `sys_user.role` | 模型最正；但要改登录、发令牌、历史数据迁移，与本项目目标无关 | 否决（记录为未来项） |

## 5. 设计

### 5.1 数据模型

```sql
-- 权限定义（动作清单）
CREATE TABLE permission (
  code        VARCHAR(64) PRIMARY KEY,   -- 'finding:review'
  name        VARCHAR(120) NOT NULL,     -- '风险复核'
  module      VARCHAR(64)  NOT NULL,     -- 'finding'（界面分组用）
  description VARCHAR(500) NOT NULL DEFAULT '',
  enabled     TINYINT(1)   NOT NULL DEFAULT 1,
  created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 角色授权
CREATE TABLE role_permission (
  role_code   VARCHAR(64) NOT NULL,      -- 'ADMIN' / 'USER'（对应 sys_user.role）
  permission  VARCHAR(64) NOT NULL,
  granted_at  TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
  granted_by  VARCHAR(120) NOT NULL DEFAULT '',
  PRIMARY KEY (role_code, permission),
  CONSTRAINT fk_rp_permission FOREIGN KEY (permission) REFERENCES permission(code)
);
```

**为什么 `role_code` 用字符串而不是 `sys_role.id`**：鉴权时手里只有 `sys_user.role`
（字符串），用字符串直接查无需 join，也不会因为角色表重建导致授权错位。

### 5.2 动作清单（v1 只收 Copilot 需要的 + 对应页面已有写操作）

| 权限串 | 名称 | 模块 | 对应页面接口 |
|---|---|---|---|
| `finding:review` | 风险复核 | 风险 | `POST /api/findings/{id}/review`、`PUT /api/findings/{id}/vex`、`POST /api/findings/vex/import` |
| `finding:retest` | 发起复测 | 风险 | `POST /api/findings/{id}/retest` |
| `remediation:draft` | 整改草稿维护 | 风险 | `PUT /api/remediation-drafts/{id}`、`POST /{id}/review`、`DELETE /{id}`、**`POST /api/ai/findings/{id}/remediation-drafts`（生成草稿）** |
| `scan:create` | 发起扫描 | 扫描 | `POST /api/scans`（multipart 与 JSON 两个重载） |
| `scan:cancel` | 取消扫描 | 扫描 | `POST /api/scans/{id}/cancel`、`DELETE /api/scans/{id}` |
| `project:edit` | 项目维护 | 项目 | `POST /api/projects` |
| `asset:edit` | 资产维护 | 资产 | `POST/PUT/DELETE /api/assets*` |

**权限码以本节为准**（与 `web/src/access/permissions.ts` 的既有枚举逐字一致）：代码与数据库用的是
`project:edit` / `asset:edit`，不是早期草稿里的 `project:create` / `asset:write`。复用既有枚举
是为了不让前端出现两套码，改名会同时打破前后端契约。

`v1` 覆盖 **20 个写端点**（6 个 Controller）：上述动作对应的端点，加上 `ScanController` 的
`reingest` / `attach-project` / `upload-url` 与 `AiController` 的 `suggestion` —— 这四个显式标
`@NoPermissionRequired` 并各带一行理由（本轮范围外）。

**已知语义放宽**：`DELETE /api/scans/{id}` 复用 `scan:cancel`，因为 7 个码里没有删除项，
而新增第 8 个码需要新迁移（V23 已应用，改它会破坏 Flyway checksum）。代价是**只要被授予
cancel 就能删除扫描**。若将来出现「可取消但不可删除」的角色，必须先补 `scan:delete`。

不收录（保持现状，仍只有管理员能做的走 `AdminGuard`）：AI 配置、知识库、用户管理、
许可证策略、检查表模板、系统设置。这些已经是 admin-only，本轮不动。

### 5.3 鉴权机制

```java
@Retention(RUNTIME) @Target(METHOD)
public @interface RequirePermission {
  String value();   // 'finding:review'
}
```

`AuthInterceptor` 在完成租户/身份注入后，读取处理器方法上的注解，判定：

```
has = role_permission 中存在 (当前用户 role, 该权限)
      || 当前用户 role == 'ADMIN'   // 管理员恒定放行，防止误配把自己锁死
```

**为什么 ADMIN 恒定放行**：权限表配错时，如果连管理员都被拒绝，就没有人能从界面上
把权限改回来（死锁）。这条兜底必须是代码而不是数据。

**为什么用注解而不是在每个方法里写 if**：注解可以在 `AuthInterceptor` 一处统一判定，
漏加注解等于“未受保护”，可以用一个测试扫描全部写端点、断言每个都有注解或明确
标注 `@NoPermissionRequired`——把“忘记加”变成测试失败而不是静默漏洞。

### 5.4 判定范围：只保护写端点

GET 不改数据，本轮不纳入（避免大范围回归）。写端点（POST/PUT/DELETE）必须要么有
`@RequirePermission`，要么显式 `@NoPermissionRequired`（用于登录、公开健康检查等）。

### 5.5 初始化数据（保证上线零行为变化）

```sql
-- 全部权限
INSERT INTO permission (code, name, module) VALUES
  ('finding:review','风险复核','finding'),
  ('finding:retest','发起复测','finding'),
  ('remediation:draft','整改草稿维护','remediation'),
  ('scan:create','发起扫描','scan'),
  ('scan:cancel','取消扫描','scan'),
  ('project:edit','项目维护','project'),
  ('asset:edit','资产维护','asset');

-- 当前实际行为：任何登录用户都能做 → ADMIN 与 USER 都授予
INSERT INTO role_permission (role_code, permission, granted_by)
  SELECT 'ADMIN', code, 'migration' FROM permission
  UNION ALL
  SELECT 'USER',  code, 'migration' FROM permission;
```

**这一条是关键**：不加这个种子，改写后的接口会立刻把普通用户挡在门外，属于行为回归。
种子等于“把今天的事实写下来”，之后由管理员决定是否收紧。

### 5.6 管理界面

系统设置 → 「角色权限」页：角色（管理员 / 业务用户）× 权限矩阵，勾选即保存。

- 保存调 `PUT /api/system/permissions/{roleCode}`，body 为权限串列表
- 仅 ADMIN 可访问（沿用 `AdminGuard`）
- 改动写审计（`action=UPDATE_ROLE_PERMISSION`，detail 含新增/移除项）
- 界面明确提示「管理员恒有全部权限，此处的勾选只影响非管理员角色」

### 5.7 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/system/permissions` | 权限清单 + 各角色已授予（ADMIN only） |
| `PUT` | `/api/system/permissions/{roleCode}` | 覆盖式保存某角色的权限（ADMIN only） |
| `GET` | `/api/auth/me/permissions` | 当前用户的权限串列表（前端据此隐藏按钮） |

### 5.8 前端

- 拿到 `me/permissions` 后放进 `AuthContext`
- 现有 `web/src/access/permissions.ts` 的死代码改为真实实现（`hasPermission(code)`）
- 用权限控制按钮可见性（如无 `finding:review` 则风险详情页不显示复核按钮）

## 6. 测试策略

| 层次 | 覆盖 |
|---|---|
| 迁移测试 | V23 建表 + 种子；断言 ADMIN/USER 都有全部 7 个权限（零行为变化） |
| 鉴权单测 | 有权限放行 / 无权限 403 / ADMIN 恒定放行 / 权限被 `enabled=0` 后拒绝 |
| 注解覆盖测试 | 扫描所有 Controller 写端点，断言每个都有 `@RequirePermission` 或 `@NoPermissionRequired`（防漏加） |
| 集成测试 | 普通用户调 `finding:review` 在授予前 403、授予后 200 |
| 界面测试 | 权限矩阵渲染、勾选保存、非管理员看不到入口 |

## 7. 实施顺序

1. V23 迁移 + 回滚 + 种子
2. `RequirePermission` 注解 + `AuthInterceptor` 判定 + 权限服务
3. 给 7 个动作对应的写端点加注解；补注解覆盖测试
4. `me/permissions` + 前端 `hasPermission` 落地
5. 管理界面（权限矩阵）

## 8. 留给实现者的选择

- 权限串命名统一 `模块:动作`，小写
- 权限 `enabled=0` 表示“全局停用该动作”，判定时视为未授予（用于紧急关闭某类操作）
- 不在本轮做权限缓存；每次请求查一次 `role_permission`（数据量 < 20 行，可忽略）
