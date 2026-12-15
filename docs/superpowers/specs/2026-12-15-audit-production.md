# OpenSCA 生产可运营性审计（多租户 / 审计 / 可恢复 / 可交付）

> 审计日期：2026-12-15 · 范围：`D:\AI编程项目\供应链\opensca`（Spring Boot API + FastAPI/Python 扫描器 + React Web + docker compose）
> 方式：**只读**。未修改源码、未重启容器、未写库。唯一写入物 = 本报告文件。
> 证据形式：`path:line`、只读 `docker`/`mysql` 命令输出、`git` 输出。

---

## 0. 结论（先说能不能接真客户）

**结论：这是"功能已贯通、运营面仍是试验台"的形态。业务主线真实可跑，但不能以"多租户 SaaS / 可审计 / 可恢复"的名义对外承接。**

一句话定位：**单租户可信、多租户不可信；能演示、不能托管。**

判定依据（详见各轴）：

| 观察 | 事实 |
|---|---|
| 数据面租户隔离 | **基本做到了**（实测 `GET /api/projects` 只回 23/24，跨租户项目 2 直接 404） |
| 管理面租户隔离 | **完全没有**（任一租户的 ADMIN 可列出并重置**所有**租户的账号口令，见 §1.3） |
| 租户生命周期 | **不可运营**（无 tenant/workspace 接口；第二个租户 0 个用户，只能靠 SQL 上线） |
| 审计可信度 | 1423 行、55 种动作，但**无登录审计、无扫描创建审计**、有运行时总开关、90 天后 DELETE 搬仓、无租户维度、无防篡改 |
| 恢复能力 | MySQL 有夜间备份；**MinIO 备份任务已被禁用**，最近一次运行因磁盘写满失败并留下截断包 |
| 传输安全 | **纯 HTTP**（TLS 配置是注释），JWT 明文过网 |
| 交付合规 | README 声称 Apache-2.0，**仓库无 LICENSE 文件**；无 SLA/DPA/隐私/保留期文档 |

对客户可讲的话：**"可交付的评估作业平台（单客户独立部署）"**。
不可讲的话："多租户 SaaS 平台""通过等保/可审计""数据可恢复有 SLA"。

---

## 1. 轴 1：多租户隔离（最高危）

**等级：阻断（BLOCKER）** — 不是数据面泄漏，是**管理面跨租户**。

### 1.1 租户是怎么解析的（链路属实、方向正确）

1. 登录时租户从 `sys_user.tenant_id` 读出并写入 JWT claim：
   `spring-api/src/main/java/com/opensca/api/auth/AuthService.java:94-95, 110-112`
2. 每请求由拦截器把会话写入 ThreadLocal：
   `.../config/AuthInterceptor.java:203-207`（写完），`:210-215`（`afterCompletion` 必清，防线程复用串号）
   `.../security/TenantContext.java:17`（ThreadLocal 定义）
3. 服务层统一入口、**fail-closed**：
   `.../security/TenantScope.java:21-30`（无登录用户 / `tenant_id` 为空 → 抛 `ForbiddenException`，不是放行）
4. 拦截器注册范围覆盖全部业务路径，仅放行登录与健康检查：
   `.../config/AppConfig.java:76-80`（`/api/**`，排除 `/api/auth/login`、`/api/health`）
5. 所有控制器都挂在 `/api` 下（`@RequestMapping` 全量扫描，28 个前缀无一例外）→ 没有"路径不在 `/api/**` 因而不过拦截器"的旁路。

**实测（只读）**：以部署自带管理员登录（`tenantId=1`）后

```
GET /api/projects     → 23 条，seed-project-t2(id=2, tenant_id=2) 不在其中
GET /api/projects/2   → 404（不泄露存在性）
GET /api/enterprise/dashboard → total_projects=23（DB 中 project 总数 24）
```

隔离是**真的**，而且是"查不到即不存在"的写法（`.../customer/CustomerScope.java:35-49`、`.../compliance/ComplianceService.java:27-33`）。
`finding`/`asset`/`report`/`sbom_record` 等表**没有** `tenant_id`，一律经 `project_id IN (SELECT id FROM project WHERE tenant_id = ?)` 推导；这类查询在
`.../finding/FindingService.java:291-310`（先按租户取行再改）、`.../sbom/SbomService.java:309-320`（所有 SBOM 读路径都先过 `getSbom` 的租户校验）等处写法一致。

**有 `tenant_id` 的表（16 张，实测 `information_schema`）**：
`checklist_assessment, checklist_template, component_edge, component_node, copilot_action_proposal, copilot_conversation, customer, license_policy, project, project_risk_score, remediation_draft, scan_task, supplier, sys_user, terminology_profile, workspace`
**没有 `tenant_id` 的表（靠 join 推导）**：`finding, finding_review, finding_retest, asset, report, sbom_record, scan_result, audit_log, checklist_item, checklist_response, permission, role_permission, system_setting, system_config, sys_role, sys_user_role, tenant`。

### 1.2 风险点 A：权限注解覆盖率只有 7 个控制器（结构缺口）

`.../permission/PermissionAnnotationCoverageTest.java:50-62` 自己写在注释里：

> `CONTROLLERS` 是一份**硬编码清单**，只含 v1 纳入动作权限的 7 个控制器。新增一个控制器类不会自动进入这里。

实测统计（28 个 `*Controller.java`）：

```
总端点 153 / 写端点 69 / @RequirePermission 25 / @NoPermissionRequired 18 / 控制器内 AdminGuard 调用 14
```

即：**69 个写端点里，26 个既没有动作权限注解、也没有显式豁免注解**，其中 8 个控制器连服务层 `AdminGuard` 都没有，任何登录用户（任意租户的 USER）都能调用：

| 控制器 | 写端点数 | 是否有动作权限 / AdminGuard |
|---|---|---|
| `CustomerController` (`/api/customers`) | 5 | ❌ 都没有（`CustomerService` 无 `AdminGuard`） |
| `SupplierController` (`/api/suppliers`) | 3 | ❌ 都没有 |
| `ChecklistAssessmentController` (`/api/checklist/assessments`) | 9 | ❌ 都没有 |
| `ReportGenerationController` / `ReportCompositeController` | 1 / 1 | ❌ 都没有 |
| `SbomController` (`/api/sbom`) | 1 | ❌ 都没有 |
| `BinaryController` (`/api/binary`) | 1 | ❌ 都没有（500MB 上传入口） |

`@NoPermissionRequired` 的 18 处分布在 `AiController:39`、`CopilotController:69,118,132,158,177,194`、`ScanController:52,79,218`、`PermissionController:88`。
这些**多数是合理豁免**（只读计算 / 本人会话 / 逐动作判权），但 `ScanController:52`（reingest）、`:79`（attachProject）在注释里明写"本轮范围外，待补"——即**已知未收口**。

### 1.3 风险点 B（阻断）：管理面完全不带租户

| 位置 | 事实 | 后果 |
|---|---|---|
| `.../system/UserAdminService.java:56-61` | `SELECT ... FROM sys_user ORDER BY id` —— **无 tenant 过滤** | 任一租户 ADMIN 可枚举**全平台**用户名、角色、`tenant_id`、`customer_id` |
| `.../system/UserAdminService.java:375-381` | `getById` 直接复用上面的 `list()` 再内存过滤 | 跨租户用户"存在性"校验被绕过 |
| `.../system/UserAdminService.java:279, 325-328, 344-345` | `AdminGuard.requireAdmin()` → 拼 `password_hash = ?` → `UPDATE sys_user SET ... WHERE id = ?`（**无 tenant**） | **任一租户 ADMIN 可重置任意租户任意用户的口令 → 直接接管对方租户，乃至全平台 ADMIN** |
| `.../audit/AuditService.java:88-107` | `SELECT ... FROM audit_log WHERE 1=1`（表本身无 `tenant_id`，见 `V1__init_core_schema.sql:170-180`） | 任一租户 ADMIN 看到**所有租户**的操作痕迹（actor/target/明细） |
| `.../enterprise/CapabilityCenterController.java:84-86` | `SELECT COUNT(*) FROM license_policy` / `FROM checklist_template`，两表都有 `tenant_id` | 跨租户计数泄露（低危，但暴露"别家有多少模板/策略"） |
| `V23__role_permission.sql:28-35` | `role_permission(role_code, permission)`，**无 tenant 维度** | 权限矩阵是全局的：无法给 A 租户做"只读"，给 B 租户做"可写" |

`AdminGuard` 语义（`.../security/AdminGuard.java:27`）= 角色集合含 `ADMIN` 即放行，而 `ADMIN` 是**平台级**角色，没有"租户管理员"这个概念。因此 `/api/users`、`/api/audit`、`/api/settings`、`/api/system/*` 这一整片管理面在跨租户意义上是**共享的**——这正是"多租户不可信"的核心。

（本条为**静态证据**：验证它需要真的去改另一个租户的口令，属写操作，本次未执行。缺口由 SQL 无 `tenant_id` 谓词 + `getById` 无租户校验两条共同构成，无需运行即可判定。）

### 1.4 风险点 C：租户/工作区接口根本不存在

`AuthInterceptor.java:43-50` 的 `ADMIN_ENDPOINTS` 里声明了 `/api/tenants`、`/api/workspaces` 两条 ADMIN 保护前缀，但全仓库 **没有任何 `TenantController` / `WorkspaceController`**（全量 `@RequestMapping` 扫描无此二前缀，`grep -r "class TenantController"` 空）。

实测后果：

```
tenant 表：2 行（id=1 default，id=2 SEED-T2）
sys_user 表：7 行，tenant_id 全为 1  ←  租户 2 一个账号都没有
```

即：**开通第二个客户 = 手工 SQL 建 tenant + 手工 SQL 建用户/绑 tenant_id**。`UserAdminService:186-190` 强制把新用户写进"当前管理员自己的租户"，所以连"用一个超管给别家建号"都做不到（只能先给那家造一个管理员，而那需要 SQL）。
多租户**能隔离但没法开业**。

### 1.5 风险点 D：防回归测试在 CI 里是 skip 的

- 全仓库唯一的租户隔离集成测试：`spring-api/src/test/java/com/opensca/api/asset/AssetServiceTenantIsolationTest.java:31`（`@Testcontainers(disabledWithoutDocker = true)`）、`:39-40`（`MySQLContainer`）。
- CI 里这条**已从硬断言降级为警告**：`.github/workflows/ci.yml:138-156`，注释原文"该断言开始失败（Tests run: 3, Skipped: 3）…… 先降级为警告跟踪"。

也就是说：**最高危的这条轴，自动化门禁实际是 0**。其余 94 个 Java 测试都是纯 JUnit + Mockito（无 `@SpringBootTest`/MockMvc），锁不住 SQL 里少写一个 `tenant_id`。

### 1.6 关于"raw jdbcTemplate 不带 tenant_id"的量化

`jdbcTemplate` 调用点共 292 处。逐文件统计的结果是：**业务服务普遍带 `tenant_id`**（`ChecklistAssessmentService` 68 处、`ScanService` 26、`GraphService` 29、`EvidenceService` 27、`LicensePolicyService` 28…），控制器层几乎不直接写 SQL。
真正"裸查"且命中租户表的只有上文 §1.3 的 `CapabilityCenterController:84-86`；`AuditService` 与 `UserAdminService` 的裸查之所以危险，不是因为漏写 `WHERE`，而是**这两张表/这套语义没有租户维度**。

风险不在"某处忘了写"，而在"**靠人记着写**"：仓库里没有 MyBatis-Interceptor / RLS / 视图隔离这类**机制性**保障，全靠 review。

---

## 2. 轴 2：认证与权限

**等级：高（HIGH）**

| 项 | 现状 | 证据 |
|---|---|---|
| 会话机制 | 无状态 JWT（HS256），非 session；`Authorization: Bearer`，**不接受 URL query 传参** | `.../config/AuthInterceptor.java:125-138` |
| 密钥 | 启动强校验：缺失或 <32 字节直接拒绝启动（无默认值兜底） | `.../auth/AuthService.java:51-58` |
| 口令存储 | BCrypt（`BCryptPasswordEncoder` 默认强度） | `.../config/AppConfig.java:22-24` |
| 口令校验 | `passwordEncoder.matches`，失败统一"用户名或密码错误" | `.../auth/AuthService.java:83-87` |
| 爆破防护 | Redis 滑动窗：1 分钟 5 次→429；账号 10 次锁 15 分钟；IP 30 次锁 15 分钟；`BACKOFF_MAX=2s` | `.../auth/LoginThrottle.java:38-46` |
| 管理员播种 | **拒绝**空/`admin123`/`admin` 作为初始口令，抛异常拒绝启动 | `.../bootstrap/DataInitializer.java:43-52` |
| 未知权限码 | fail-closed：`granted == null → false`；只有精确 `"ADMIN"` 恒放行（防空锁死后门） | `.../permission/PermissionGuard.java:47-58` |
| 注解冲突 | 同时标 `@RequirePermission` + `@NoPermissionRequired` → 403 拒绝 | `.../config/AuthInterceptor.java:180-185`、`:309-312` |
| 门户硬隔离 | `CUSTOMER` 且非 `ADMIN` → 只允许 `/api/auth/`、`/api/portal/`，null 路径按拒绝 | `.../config/AuthInterceptor.java:251-259` |
| 内部凭据 | `/api/internal/**` 只认 `X-Internal-Token`，常量时间比较，未配置时 503 | `.../config/AuthInterceptor.java:104-117, 314-316` |
| CORS | 默认不注册；显式白名单且过滤 `*`；`allowCredentials(true)` 与通配互斥 | `.../config/AppConfig.java:54-73` |

以上都是**做得比 demo 好**的部分，值得肯定。

### 2.1 缺口一：JWT 无吊销、无登出、无实时停用

- `AuthController`（`.../auth/AuthController.java`，全 159 行）**没有 `/logout`**。
- `AuthService.parseToken`（`.../auth/AuthService.java:179-207`）只做签名+过期校验，**不回查 `sys_user.enabled`**。
- 有效期来自 `system_setting.token_hours`，实测 **24**（`SELECT * FROM system_setting` → `token_hours=24`）。

后果：改口令、停用账号、收回角色，对**在线令牌最长 24 小时无效**。这在真实客户事故响应里是硬伤（"员工离职/误操作，请立刻踢下线"做不到）。

### 2.2 缺口二：RBAC 名义存在、实质不分权

`V23__role_permission.sql:46-49` + `V30__report_export_permission.sql:24-27` 把**全部 8 个权限码同时授给了 ADMIN 和 USER**。实测：

```
role_permission: ADMIN 8 项, USER 8 项（完全相同）, CUSTOMER 1 项(portal:view)
permission 表共 9 个码
```

注释也承认："两个内置角色当前拥有相同的全部业务动作（保持现状零回归）"。
即：**没有只读角色、没有按租户的权限矩阵、没有最小权限**。叠加 §1.3 的 `role_permission` 无 `tenant_id`，连"给某客户配个只读账号"都要改代码/改全局表。

### 2.3 缺口三：口令卫生

`.env:30`（被 `.gitignore:5` 忽略、从未入库，`git log --all -- .env` 为空）里留着一行注释形式的明文口令：

```
# OPENSCA_ADMIN_PLAINTEXT=98sys2UYjGGaUKq2rXpIV4-6
```

注释自己写着"登录后请立即修改口令并删除本行"——**没删**。同文件还有 `OPENSCA_USERS`（扫描器侧账号，PBKDF2 哈希，格式合规，`.../service/auth.py:91-122`）。

### 2.4 缺口四：默认对外口令策略缺失

无口令复杂度校验以外的**过期策略**：`V19__sys_user_must_change_password.sql` 加了 `must_change_password` 列，但 `AuthService.login` 只在成功后签 token，**不读取该列、不强制跳改密**（全文无 `must_change_password` 引用）。列是死的。

---

## 3. 轴 3：审计

**等级：高（HIGH）**

### 3.1 现状（做了很多，但缺关键几类）

- 表结构：`audit_log(id, actor, action, target_type, target_id, detail_json, created_at)` —— `V1__init_core_schema.sql:170-180`。
  **无 `tenant_id`、无 `prev_hash`/链式签名、无 WORM**。
- 写入入口唯一：`.../audit/AuditService.java:109-121`，`actor` 缺省时回落到当前登录用户（`:129-138`，历史"全记 system"的问题已修）。
- 实测规模与分布：**1423 行 / 55 种动作 / 2026-09-16 → 2026-12-15**。
  高频：`SCAN_CALLBACK 566`、`COPILOT_CHAT 172`、`CHECKLIST_RESPONSE_SAVE 122`、`REINGEST_SCAN 87`、`REVIEW_FINDING 41`。

已覆盖（抽样，均有 `auditService.record(...)` 调用）：资产 CRUD、二进制上传、客户 CRUD、供应商 CRUD、项目创建、扫描取消/删除/回调/重入、风险复核/复测、VEX 更新/导入、检查表（建档/绑扫描/回填/填答/重算/导出/模板导入/版本发布）、整改草稿 4 类、报告导出（标准/综合/客户）、用户创建/更新、权限矩阵保存、系统配置、AI 配置、模型管理、情报采集、Copilot 对话与动作执行。

### 3.2 缺口 A：**没有任何认证事件**

`audit_log` 里**不存在** `LOGIN` / `LOGOUT` / `LOGIN_FAILED` / 锁定类动作（55 种动作清单实测）。
`AuthService` 构造器没有 `AuditService` 依赖，`login()`（`:66-126`）与 `LoginThrottle` 都不落库。

等保 GB/T 22239 与 SOC2 都以"登录与失败登录留痕"为最低要求。**当前无法回答"谁在什么时候从哪登进来过"**。

### 3.3 缺口 B：核心动作"发起扫描"没有审计

`ScanService` 只有 `CANCEL_SCAN:345`、`DELETE_SCAN:381`、`SCAN_CALLBACK:527`、`REINGEST_SCAN:719`。
`createTask:161`、`createObjectTask:198`、`createRepoTask:234` **全无 `auditService.record`**。

即：**上传客户源码、发起扫描**这件最敏感的事，审计里查不到（只有扫描器回调时那条 `SCAN_CALLBACK`，且主体是 `system`）。

### 3.4 缺口 C：数据下载不带审计

- `.../report/ReportController.java:35-48` `GET /api/reports/{id}/download` —— 无注解、无审计。
- `.../report/ReportService.openDownload` 内无 `auditService` 调用（全仓库 `auditService.record` 的 grep 里没有它）。
- 同理 `SbomController` 下载、`BinaryController`、`evidence` 取件。

**报告/SBOM/证据包是"客户交付物 + 源码片段"的载体，被谁下载走了没有记录**，这是审计链上最贵的一个洞。

### 3.5 缺口 D：审计可被运行时关闭（且关闭动作本身留痕，但仅此而已）

`.../audit/AuditService.java:111-114`：除 `UPDATE_SYSTEM_CONFIG` 外，`settingsService.auditLogEnabled()` 为 false 时**直接 return 不写库**。
开关落在 `system_setting.audit_log_enabled`（实测 `true`），由 `/api/settings` 修改（ADMIN，`SystemSettingsService`）。

设计上"关闭动作必留痕"是对的（注释 `:21-25` 说明），但**任一租户管理员都能把全平台审计关掉**，且无二次确认、无审批、无告警。审计对象被审计对象控制 = 不可信审计。

### 3.6 缺口 E：不是 append-only，90 天后被 DELETE 搬走

站外脚本 `C:\OpenSCA-backup\archive-audit-log.py`（由计划任务 `OpenSCA-Audit-Archive`（实测 State=Ready）调用）：

```sql
INSERT INTO audit_log_archive SELECT * FROM audit_log WHERE created_at < NOW() - INTERVAL 90 DAY;
DELETE FROM audit_log WHERE created_at < NOW() - INTERVAL 90 DAY;
```

- 有 `DELETE` → **非 append-only**。
- 冷表 `audit_log_archive` 实测 **0 行**，主表仍存 2026-09-16 起的全部 1423 行 → 该任务近期没生效或边界刚好卡住。
- 冷表也没有任何查询接口（`AuditService` 只查主表）。

### 3.7 缺口 F：不可导出、无保留期策略

- 查询：`GET /api/audit?action=&targetType=&limit=`，`limit` 硬上限 500，`ORDER BY created_at DESC`（`.../audit/AuditService.java:103-104`）。
- **无 CSV/JSON 导出端点**（`AuditController` 仅一个 `@GetMapping`）。
- 无应用内保留期策略（只有站外脚本的 90 天）；无分区、无归档校验。

---

## 4. 轴 4：数据与备份

**等级：阻断（BLOCKER）** —— "备份存在但不可恢复"正是最坏的一类。

### 4.1 备份资产现状（实测）

`opensca/backups/` 共 5 文件 / **7.1 GB**：

| 文件 | 大小 | 时间 |
|---|---|---|
| `minio_data.tar.gz` | **1591.25 MB**（疑似截断） | 2026-12-15 11:03 |
| `mysql_opensca.sql.gz` | 0.27 MB | 2026-12-15 11:00 |
| `minio_data.tar.gz` | 5531.29 MB | 2026-12-14 11:25 |
| `mysql_opensca.sql.gz` | 0.26 MB | 2026-12-14 11:00 |

另有独立一套：`D:\AI编程项目\供应链\backups\mysql\opensca_2026MMDD_023003.sql.zip`，**连续 7 天（12-09 ~ 12-15）每天 02:30 成功**，保留 14 天（`C:\OpenSCA-backup\opensca-mysql-backup.ps1` 里 `$retention = 14`，`mysqldump --single-transaction --routines --triggers`）。

### 4.2 缺口 A（致命）：MinIO 备份实际上是停的

1. `backups/backup.log` 末尾原文：
   ```
   [2026-12-15 11:00:01] ===== 每日备份开始（mode=all） =====
   bash.exe : write /dev/stdout: There is not enough space on the disk.
   [2026-12-15 11:03:20] ===== 结束，退出码 1 =====
   ```
   → 昨天那次 `mode=all`（含 MinIO）**失败**，留下的 1.59 GB `minio_data.tar.gz` 几乎确定是**截断包**。
2. 计划任务 `OpenSCA-Daily-Backup`（`scripts/backup-daily.ps1`）实测 **State = Disabled**。
   → 现在**没有任何**在跑的 MinIO 备份。还在跑的只有 `OpenSCA-MySQL-Backup`（Ready）与 `OpenSCA-Audit-Archive`（Ready）。

MinIO 里放的是什么（实测）：

```
docker exec opensca-minio du -sh /data  →  5.6 GB
/data/opensca-artifacts/{checklist-reports, checklist-templates, composite-reports, customer-reports, reports, ...}
```

即：**所有上传的客户源码包、报告、SBOM、证据包**。数据库里 `report/sbom_record/scan_task` 只有 key，**对象丢了数据就空了**（行还在，指向 404）。
当前"可恢复的 MinIO 副本"= 那个截断的 1.59 GB。**这是最硬的一条阻断。**

### 4.3 缺口 B：备份与业务同盘，且无异地

`backups/`、`backups/mysql/`、MySQL 卷 `opensca-mysql:/var/lib/mysql`（`docker-compose.yml:72-73`）、MinIO 卷 `opensca-minio:/data`（`:105-106`）**全在 D: 一块盘**。备份跑在同机上、同盘上，磁盘写满时备份与被备份对象一起完蛋（已经发生过一次）。

补充：`.gitignore` 明确不提交 `backups/`（"含敏感数据，不入库"）——这点是对的。

### 4.4 缺口 C：没有恢复演练证据

- 恢复命令**有**：`opensca/scripts/backup.sh:137` 打印、
  `docs/ops-manual.md:194`（MinIO tar 恢复）、
  `docs/offline-deployment-checklist.md:459, 511`（备份/恢复矩阵）。
- **恢复演练记录没有**：`git log` 与 `docs/` 中无任何 "restore drill / 恢复演练 / RTO / RPO" 记录；`backups/` 里除备份产物外无校验文件（无 sha256、无 `--verify` 步骤）。

按题目立论："**没有恢复测试的备份不是备份**"——当前状态正是如此：MySQL 有夜间全量（14 天）可视为可信；MinIO 只有一次成功（12-14）与一次截断（12-15），且任务已停。

### 4.5 缺口 D：MinIO 单节点、无版本化、无加密

`quay.io/minio/minio:RELEASE...` 单容器单卷（`docker-compose.yml:99-120`），无纠删码、无 replication、未配置 KMS/SSE（compose 里无 `MINIO_KMS`/`--encrypt`）。备份 tar 也是**明文**，内含客户源码。

---

## 5. 轴 5：可运维性

**等级：高（HIGH）**

### 5.1 做得对的（不必返工）

| 项 | 证据 |
|---|---|
| 健康检查 10/10 服务齐备（含 web 入口、beat 用 `/proc/1/cmdline` 探测） | `docker-compose.yml:74-79, 91-95, 111-116, 227-232, 320-325, 402-407, 437-442, 472-477, 501-506, 539-544` |
| 依赖用 `condition: service_healthy` 串起来 | 如 `:249-257`（spring-api 等 mysql/redis/minio/api 健康） |
| 端口默认只绑 127.0.0.1 | `:81, 97, 119-120, 226, 319` |
| 必填密钥用 `${VAR:?}` 强制，缺则拒绝启动 | `:190, 213, 216, 268, 274-275, 304, 307` |
| `.env` 未入库（且从未入库） | `git check-ignore -v .env` → `.gitignore:5`；`git log --all -- .env` 空 |
| 版本化 tag 机制存在 | `.deploy-state.json`、`docs/deploy/versioning-rollback-runbook.md` |

### 5.2 缺口 A：无资源限制、无日志轮转（磁盘会再炸一次）

- `docker-compose.yml` 全文**没有** `logging:` / `max-size` / `max-file` → json-file 驱动**无限增长**（实测所有容器当前 0.0 MB 只因 25 分钟前刚重启）。
- 资源限制仅 `training-worker` 有（`:434-435` `mem_limit: 4g` / `cpus: 2`）；`spring-api`、`mysql`、`minio`、`api`、`worker` 实测 `Memory=0, NanoCpus=0`（无限）。
  一个租户的大包上传/大扫描就能吃掉宿主机内存，影响其他租户（noisy neighbor 的上游原因）。

### 5.3 缺口 B：有 Actuator 和 Micrometer，但指标出口是关的

- 依赖在：`spring-api/pom.xml:27-32`（`spring-boot-starter-actuator` + `micrometer-registry-prometheus`）。
- 暴露面**只有 health/info**：`spring-api/src/main/resources/application.yml` →
  `management.endpoints.web.exposure.include: health,info`。
- 实测：`GET /actuator/prometheus` → **404**；`GET /actuator/health` → `{"status":"UP"}`；`GET /actuator/env` → 404（未误开，这点是好的）。
- `deploy/monitoring/prometheus.yml` 的抓取目标**是错的/过期的**：`postgres:9187`（本栈是 MySQL）、`worker:8001/metrics`（worker 无此端口）、`spring-api:8080/actuator/prometheus`（404）。且 `docker-compose.yml` 里**没有任何 prometheus/grafana/loki 容器**（`Select-String 'prometheus|grafana|loki|logstash'` 为空）。

结论：**监控/指标/日志聚合 = 纸面存在，实际为零**。有 `deploy/monitoring/grafana-dashboards/opensca-overview.json` 也无处可挂。

### 5.4 缺口 C：对外入口是明文 HTTP

`nginx.conf:17-26` 的 443/证书/TLS1.2-1.3/HSTS 块**整段被注释**，实际只有 `listen 80;`（`:29`），compose 用它 `0.0.0.0:80:80`（`docker-compose.yml:497`）。
→ 口令、**JWT（24 小时有效）**、客户源码上传全部明文过网。

好的部分（应保留）：安全头齐备——`X-Frame-Options DENY`、`nosniff`、`no-referrer`、严格 CSP（`nginx.conf:52-58`，且子 location 逐个补齐，注释 `:153` 说明踩过"子 location 不继承 add_header"的坑）。

### 5.5 缺口 D：扫描器是"全体共用一个"，且有**全局**并发闸（跨租户互相顶）

- 单套 `api` + `worker`（`docker-compose.yml:122, 327`），`beat` 调度。
- 配额常量（`.../scan/ScanService.java:66-69`）：
  ```java
  MAX_REPO_SCANS_PER_PROJECT = 2L;      // 按项目，合理
  MAX_UPLOAD_SCANS_RUNNING = 3L;        // 全局
  ```
  校验处 `:274-286` 的 SQL：
  ```sql
  SELECT COUNT(*) FROM scan_task WHERE status IN ('QUEUED','RUNNING')   -- 无 tenant 过滤
  ```
  → **A 租户连发 3 个上传扫描，B/C/D 租户全部收到"平台正在运行的上传扫描已达上限 3"**。这是明确的跨租户资源冲突 / 拒绝服务面。
- 无按租户的速率/并发/存储配额（`permission`/`plan`/`quota` 表均不存在）。
- 扫描器自己另有一套库（`DATABASE_URL: ""`，`:160`；`db.py` 全是 SQLite 语法 `CREATE TABLE IF NOT EXISTS` / `ON CONFLICT ... DO UPDATE` / `DROP COLUMN IF EXISTS`）→ **双写/双源**：MySQL 有 `scan_task/finding`，扫描器 SQLite 也有 `scan_tasks/findings`。对账只靠回调，没有一致性校验任务。

### 5.6 缺口 E：容器以 root 跑、无最小权限

实测：`opensca-spring-api User=`（空 = root）、`opensca-mysql User=`（root）、`opensca-api User=opensca`。
`HostConfig`：`Privileged=false`（好），`SecurityOpt=null`、`CapAdd=null`（无 `no-new-privileges`、未 drop capabilities）。
`docker inspect` 可见全部业务密钥（无 docker secrets / Vault）。

### 5.7 单点清单

| 组件 | 副本数 | 挂了会怎样 |
|---|---|---|
| `opensca-mysql` | 1 | 全站不可用（已无事务外的降级） |
| `opensca-minio` | 1 | 上传/下载/报告全挂；数据无冗余 |
| `opensca-redis` | 1 | 登录节流失效 + Celery broker 断（worker 停摆） |
| `opensca-api/worker` | 1/1 | 扫描停摆 |
| `opensca-spring-api` | 1 | API 全挂 |
| 宿主机 D: 盘 | 1 | 数据库 + 对象存储 + 备份**同时**丢（已发生过一次写满） |

---

## 6. 轴 6：部署与升级

**等级：中（MEDIUM）**（流程与文件齐，但"能不能真回滚"没有闭环）

### 6.1 做得对的

- **回滚 SQL 100% 覆盖**：`spring-api/src/main/resources/db/migration/V1..V30` 共 30 个迁移，`db/rollback/` 下 **30 个对应 `.rollback.sql`**（逐一点对，无缺）。这在本类项目里相当罕见，值得保留。
- **CI 是真的，不是模板**（`.github/workflows/ci.yml`，365 行）：
  - `python`：py3.10–3.13 矩阵 + `ruff check` + `pytest --cov-fail-under=68`（`:25-59`）
  - `frontend`：`npm run lint` / `typecheck` / `test:coverage` / `build`（`:71-104`）
  - `java`：`mvn -B -ntp test`（`:112-136`）
  - `e2e`：Playwright chromium（`:161-190`）
  - `docker`：双架构 build+push GHCR + SLSA attestation（`:195-261`）
  - `build-modes`：离线/在线两条构建路径都实测（`:293-365`，还断言 `Using prebuilt ...` 日志标记）
  - `version-gate`：引擎版本固定值校验（`:266-288`）
  - `copilot-eval`：无密钥时**明确 skip 并声明"这不是通过"**（`.github/workflows/copilot-eval.yml:61`）——诚实。
- 部署/回滚有 runbook：`docs/deploy/versioning-rollback-runbook.md`（版本规则、`-Rollback`、手工回滚、DDL 回滚原则"先回应用，列多出来不报错"）。

### 6.2 缺口 A：`-Rollback` 现在跑不通（回滚指针指向不存在的镜像）

`.deploy-state.json`：
```json
{"current":{"springTag":"v3.0.11-5219e343","scannerTag":"latest"},
 "previous":{"springTag":"opensca-spring-api:latest","scannerTag":"latest"}}
```
实测本机镜像（`docker images`）：
```
opensca/spring-api   local, pre-fixwave        ← 没有 v3.0.11-5219e343，也没有 opensca-spring-api:latest
opensca-scanner      latest
```
且**正在跑的**不是 state 文件里那个：`docker inspect` → `opensca-spring-api -> opensca/spring-api:local`。
→ runbook §4 的"读 previous，用旧 tag 重新 up"会失败（image not found）。**回滚能力 = 未验证**。

顺带：`scannerTag: latest` 与 runbook §1 的"tag 必须是 `<VERSION>-<git_sha8>`"自相矛盾，版本固定实际没生效。

### 6.3 缺口 B：无镜像仓库、无零停机

- runbook §6 自认："镜像仓库为本地 Docker（无远端 push）；跨机交付用 `docker save/load`"。scanner 镜像 4.12 GB、spring-api 578 MB → 交付靠 U 盘式搬运。
- 每个服务 **replica = 1**，`docker compose up -d` 是"重建容器"，Flyway 又在**应用启动时**跑迁移（`application.yml` `spring.flyway.enabled: true`）→ **升级 = 停机窗口**，且旧镜像回滚不会撤销 DDL（runbook §5 已说明）。
- 前端 `web/dist` **不在 git**（`git ls-files web/dist` 空）却由 compose 以 bind-mount 提供（`docker-compose.yml:490-495`）→ 交付物必须现场 `npm run build`，`docker compose build web` 是空操作（compose 注释 `:491-493` 自己写了这个坑）。
- `deploy-containers.ps1` **不在仓库里**，在父目录 `D:\AI编程项目\供应链\deploy-containers.ps1`（`opensca/deploy-containers.ps1` 不存在）→ 部署脚本未纳入版本控制，runbook 的路径依赖开发者本机布局。
- 镜像构建上下文含开发期 bind-mount（`./opensca_scanner/...:ro`、`./web/dist:ro`、`./config.json:ro`）→ **线上跑的是工作树，不是不可变镜像**。runbook 提到 `-ProdShape` 才去源码挂载，但当前运行态是 dev 形态（`docker inspect` 卷挂载确认）。

### 6.4 缺口 C：CI 有一处门禁被主动放宽

`.github/workflows/ci.yml:138-156`：租户隔离集成测试从 `exit 1` 降级为 `::warning`。CI 的其余部分是硬的，这一处是**唯一被软化的安全门禁**，恰好压在最高危轴上。

---

## 7. 轴 7：合规与交付

**等级：高（HIGH）**

### 7.1 License：声称 Apache-2.0，仓库里没有 LICENSE

```
README.md:6   [![License](.../Apache--2.0-green)](LICENSE)
README.md:287 ## 许可证
README.md:289 Apache-2.0 License
Get-ChildItem -Filter LICENSE*  →  空
```
→ 徽章与正文都指向一个**不存在的文件**。对外交付时这是第一个会被法务挡回来的点（尤其项目还捆了 trivy/osv-scanner/jelly/semgrep 等第三方件，需要 NOTICE/第三方许可清单，仓库也没有）。

### 7.2 无任何客户面文档

全量搜索 `docs/**/*.md` 的 `SLA|DPA|数据处理协议|隐私政策|隐私声明|数据保留|保留策略|数据删除`：

- `SLA` 唯一命中是 `decisions/remediation-draft-design-2026-09-17.md:42`（"指派/跟踪/关闭/SLA 属完整工单系统，另立设计" —— 讲的是**工单** SLA，不是服务等级）。
- `DPA` / 隐私政策 / 数据保留：**零命中**。

现有文档全是内部向（`user_manual.md`、`operation-manual.md`、`ops-manual.md`、`gap-analysis`、`superpowers/specs/*`）。**没有一份可以给客户签的东西**：没有 SLA、没有 DPA、没有数据处理与删除承诺、没有安全白皮书、没有保留期与销毁流程。

### 7.3 隐私故事：客户源码去哪了（这是最容易被客户安全评审问死的）

1. **上传件是源码**：`/api/scans` 上传包 → MinIO `opensca-artifacts`（`report/sbom_record/scan_task` 只存 key）。
2. **静态存储未加密**：MinIO 无 SSE/KMS（compose 无相关配置），备份 tar 明文（`backups/minio_data.tar.gz`）。
3. **审计不含下载**：谁把源码/报告取走了没有记录（§3.4）。
4. **默认会把数据发给第三方大模型**：
   - `.../system/AiConfigService.java:142-147`：
     ```java
     view.put("llm_endpoint", stringOrDefault(stored, "llm_endpoint",
         "https://api.deepseek.com/v1/chat/completions"));
     view.put("llm_anonymize_paths", booleanOrDefault(stored, "llm_anonymize_paths", false));
     ```
     → 默认外发域名 = `api.deepseek.com`（公网 SaaS），**路径匿名化默认关闭**。
   - 送出去的内容包含 `raw_json`（扫描器原始 finding，含组件/文件/证据字段）：`.../ai/AiService.java:62-90`（`payload.putAll(finding.rawJson())`）。
   - `OPENSCA_COPILOT_ACTIONS_ENABLED` 实测为 `true`（`.env`），Copilot 写动作开启。

   一个"供应链安全评估"平台默认把客户代码相关数据发给境外 SaaS，且无开关说明、无 DPA、无客户同意流。**必须默认为 `false` + 本地模型 + 显式声明。**

5. **保留期**：无策略。Copilot 会话 30 天清理（`application.yml` `retention-days: 30` + `CopilotConversationPurgeJob`），审计 90 天搬冷表（站外脚本），**扫描件/报告/SBOM 永久保留，无删除 API、无按租户销毁流程**。

### 7.4 值得写进交付物的真实能力（不必抹掉）

- 等保基线：`dengbao_general` 已补到 GB/T 22239-2019 三级 8.1（10 域 / 71 项 / 211 条测评项）——`docs/superpowers/specs/2026-12-15-dengbao-general-full-baseline.md`。
- 报告产物真实：标准报告 HTML 自包含、PDF 经 Playwright 实测 200（`docs/superpowers/specs/2026-12-15-final-gap-assessment.md:32`）。
- 门户越权已实测（CUSTOMER 越权 403 / 跨客户 404，同文 `:16`）。

---

## 8. 风险表

| 轴 | 现状（关键证据） | 等级 | 具体缺口 → 建议 |
|---|---|---|---|
| **1. 多租户隔离** | 数据面是真的（`TenantScope.java:21-30`、`AuthInterceptor.java:203-207`；实测 `GET /api/projects` 23/24、跨租户 id → 404）。但管理面无租户：`UserAdminService.java:56-61`（`SELECT` 无 where）、`:344-345`（`UPDATE sys_user ... WHERE id=?`）、`AuditService.java:88-107`；`audit_log` 无 `tenant_id`（`V1:170-180`）；`role_permission` 无 `tenant_id`（`V23:28-35`）；无 tenant/workspace 接口（`AuthInterceptor.java:46-47` 声明了不存在的路径）；隔离测试在 CI 被降级（`ci.yml:143-156`） | **阻断** | ① 管理面加租户谓词（`sys_user`、`audit_log` 加 `tenant_id`，`list/update/delete` 全部 `AND tenant_id=?`）；② 引入"租户管理员 vs 平台管理员"两级角色，`/api/users`、`/api/audit`、`/api/settings` 按级收敛；③ 补 `TenantController`/`WorkspaceController`（开通/停用/改名）；④ 把 `AssetServiceTenantIsolationTest` 恢复成 CI 硬断言，并补"跨租户越权矩阵"用例（每控制器至少 1 条） |
| **2. 认证与权限** | JWT HS256 + 密钥≥32B 强校验（`AuthService.java:51-58`）；BCrypt（`AppConfig.java:22-24`）；Redis 节流（`LoginThrottle.java:38-46`）；权限 fail-closed（`PermissionGuard.java:47-58`）；管理员播种拒绝默认口令（`DataInitializer.java:43-52`）。缺：无登出/无吊销、不复查 `enabled`（`parseToken:179-207`，token_hours=24）；ADMIN==USER 全等（`role_permission` 实测各 8 项）；69 写端点中 26 个无注解、8 个控制器无 AdminGuard；`.env:30` 留明文口令；`must_change_password` 列未被读取 | **高** | ① 加 `jti` + 吊销表/Redis 黑名单 + `/logout`，关键操作前复查 `sys_user.enabled`；② 拆分只读角色，把 `role_permission` 加 `tenant_id` 或引入租户级覆盖；③ 把 `PermissionAnnotationCoverageTest` 的硬编码 7 控制器改成"扫描全部 `*Controller`，白名单显式豁免"，未标注即 CI 红；④ 删 `.env` 明文口令、首次登录强制改密（接上 V19 的列） |
| **3. 审计** | 1423 行 / 55 动作，写入点 71 处、覆盖面广；`actor` 回落登录用户（`AuditService.java:129-138`）。缺：无登录/登出/失败登录；无 `CREATE_SCAN`（`ScanService` 只有 `:345,381,527,719`）；下载不审计（`ReportController.java:35-48`）；运行时总开关（`AuditService.java:111-114`）；90 天后 `DELETE` 搬冷表（`C:\OpenSCA-backup\archive-audit-log.py`，`audit_log_archive` 实测 0 行）；表无 `tenant_id`、无链式哈希；无导出端点 | **高** | ① 补认证事件（成功/失败/锁定/登出）与扫描创建、报告/SBOM/源码下载审计；② 审计表加 `tenant_id` + `prev_hash`（每租户一条链）+ 只插不改不删，冷表改"分区+只读账号"而非 `DELETE`；③ 审计开关改为"双人审批 + 不可关闭（仅可降级为采样并标注）"；④ 加 `GET /api/audit/export`（CSV/JSON）+ 保留期配置化（≥180 天） |
| **4. 数据与备份** | MySQL：夜间 02:30 全量 + 14 天保留，连续 7 天成功（`C:\OpenSCA-backup\opensca-mysql-backup.ps1`）。MinIO：`backups/backup.log` 记 12-15 `exit 1`（`not enough space on the disk`），留下 1.59 GB 疑似截断包；`OpenSCA-Daily-Backup` 计划任务 **Disabled**；MinIO 实测 5.6 GB 客户源码/报告，单节点无副本 | **阻断** | ① 立刻重新启用并修好 MinIO 备份（换目标盘/异地、失败要告警而非只写日志）；② 备份加 `sha256` + 完整性校验 + 恢复演练（至少季度一次并留记录）；③ MinIO 开版本化/纠删码或多节点，对象加密（SSE-KMS）；④ 备份出机器（对象存储/异地 NAS），与业务盘解耦；⑤ 把"备份成功/失败"接进监控 |
| **5. 可运维性** | 10/10 健康检查、依赖 `service_healthy`、端口绑 127.0.0.1、密钥 `${VAR:?}` 强必填（`docker-compose.yml:74-79, 249-257, 319, 213`）。缺：无 `logging` 限制（json-file 无限涨）；仅 training-worker 有 `mem_limit`（`:434-435`），其余实测 `Memory=0/NanoCpus=0`；`/actuator/prometheus` **404**（`application.yml` 只暴露 health,info）；`prometheus.yml` 目标过期且无 prometheus/grafana 容器；nginx TLS 整段注释、`0.0.0.0:80`（`nginx.conf:17-29`、compose `:497`）；扫描并发 `MAX_UPLOAD_SCANS_RUNNING=3` **全局无租户**（`ScanService.java:69,274-286`）；spring-api/mysql 以 root 跑 | **高** | ① 全服务加 `logging.max-size/max-file`、加 CPU/内存 limit；② 打开 `/actuator/prometheus` 并把 prometheus+grafana 落成 compose 服务（或修掉那份过期配置）；③ 前置 TLS（证书/SBC/网关），强制 HTTPS + HSTS；④ 扫描配额改按租户（每租户并发/存储/队列），并加按租户限流；⑤ 容器 non-root + `no-new-privileges` + drop caps；⑥ 补 MySQL/MinIO/Redis 的 HA 或至少声明 RTO/RPO 不可用 |
| **6. 部署与升级** | rollback SQL 30/30 齐备；CI 真跑（python 4 版本+覆盖率 68%、frontend lint/typecheck/test/build、java mvn test、Playwright E2E、双架构 build、离线/在线双模构建、引擎版本门禁）；runbook 存在（`docs/deploy/versioning-rollback-runbook.md`）。缺：`.deploy-state.json` 的 `current/previous` tag **本机都不存在**（只有 `local`/`pre-fixwave`/`latest`）→ `-Rollback` 跑不通；无镜像仓库（`docker save/load`）；replica 全 1 + Flyway 启动迁移 → 升级即停机；`web/dist` 不入库却 bind-mount；`deploy-containers.ps1` 在仓库外；运行态是 dev 形态（源码挂载）；CI 软化了一处安全门禁 | **中** | ① 建镜像仓库（Harbor/GHCR 私有），强制 `<VERSION>-<sha8>` tag，`deploy-state` 由脚本自动写入并校验镜像存在；② 回滚演练一次并记录（应用回滚 + DDL 回滚各一次）；③ 前端产物进镜像（去掉 dist bind-mount），`deploy-containers.ps1` 入仓；④ 升级走"先扩新副本→健康→切流→缩旧"，或至少给出维护窗口与数据备份前置步骤 |
| **7. 合规与交付** | 等保三级基线、报告/门户能力真实。缺：README 声称 Apache-2.0 但**无 LICENSE 文件**（`README.md:6,289`）；无 SLA/DPA/隐私政策/数据保留与删除流程（全 docs 搜索零命中）；客户源码静态不加密、下载不审计；LLM 默认外发 `api.deepseek.com` 且 `llm_anonymize_paths=false`（`AiConfigService.java:142-147`）；无第三方许可清单 | **高** | ① 补 `LICENSE`（Apache-2.0 全文）+ `NOTICE` + 第三方许可清单（trivy/osv/semgrep/jelly 等）；② 写客户面材料：SLA（含 RTO/RPO）、DPA、数据处理与保留/删除说明、安全白皮书；③ LLM 默认关、默认本地模型、外发需显式开启并写进 DPA，`llm_anonymize_paths` 默认 `true`；④ 上传件加密存储 + 生命周期策略（如 90/180 天可配）；⑤ 提供按租户的数据导出与销毁接口 |

---

## 9. Top 5 阻断项（上真客户之前必须清掉）

### B1. 管理面跨租户：任一租户管理员可接管任意账号 —— **安全阻断**

`.../system/UserAdminService.java:56-61`（`SELECT ... FROM sys_user` 无租户过滤）+ `:344-345`（`UPDATE sys_user ... WHERE id = ?` 无租户过滤）+ `:279` 只校验 `AdminGuard`（平台级 ADMIN）。
调用链：`POST/PATCH /api/users/{id}`（`UserAdminController`，ADMIN 前缀）→ 传 `password=...` → 目标可以是**另一个租户**的用户。
配套：`/api/audit` 同样跨租户可读（`AuditService.java:88-107`）。
**修法**：`sys_user` 与 `audit_log` 加 `tenant_id`；所有管理面查询/更新加 `AND tenant_id = ?`；`getById` 改为按租户取；引入平台超管与租户管理员两级。

### B2. MinIO 备份已停、最近一次失败并留下截断包 —— **可恢复性阻断**

`backups/backup.log` → `2026-12-15 11:03:20 结束，退出码 1`（`There is not enough space on the disk`）；计划任务 `OpenSCA-Daily-Backup` = **Disabled**；MinIO 实测 5.6 GB 客户源码/报告，单节点、无副本、无加密。
**现状 = 没有可用的对象存储备份，也没有恢复演练记录。**
**修法**：换备份目标（异盘/异地/对象存储）、加完整性校验与失败告警、恢复演练留档、MinIO 开版本化与多节点。

### B3. 审计不足以支撑"可审计"三个字 —— **合规阻断**

无登录/失败登录（`AuthService` 无 audit 依赖）、无"发起扫描"（`ScanService:161/198/234` 无 record）、下载不审计（`ReportController:35-48`）、运行时总开关（`AuditService:111-114`）、90 天 `DELETE` 搬冷表（`archive-audit-log.py`）、无 `tenant_id`、无防篡改、无导出。
**修法**：补齐认证/扫描/下载三类事件；审计改只插不改、加哈希链与只读账号；开关改审批制；加导出与保留期配置。

### B4. 多租户"能隔离、不能开业" —— **运营阻断**

无 `TenantController`/`WorkspaceController`（`AuthInterceptor.java:46-47` 保护的是不存在的路径）；`sys_user` 7 行全在 tenant 1，tenant 2 零用户；新建用户强制落在操作者租户（`UserAdminService.java:186-190`）；`role_permission` 全局且 ADMIN==USER（各 8 项）→ 无法给客户做最小权限。
**修法**：补租户 CRUD 与"平台超管代建租户管理员"的受控路径；`role_permission` 加租户维度；补只读/审计员等角色。

### B5. 传输与隐私：明文 HTTP + 客户源码默认外发给第三方模型 —— **交付阻断**

`nginx.conf:17-26` TLS 全注释、`:29` 只听 80、compose `0.0.0.0:80`（JWT 24h 有效，明文过网）；
`AiConfigService.java:142-147` 默认 `https://api.deepseek.com/v1/chat/completions` 且 `llm_anonymize_paths=false`，送出的 `rawJson` 含源码相关字段（`AiService.java:62-90`）；
无 `LICENSE`、无 SLA/DPA/隐私文档、上传件未加密存储。
**修法**：强制 HTTPS + HSTS；LLM 默认关闭/本地化、路径匿名化默认开、外发写进 DPA；补 LICENSE/NOTICE/SLA/DPA/保留期与删除流程。

---

## 10. 附：复核命令（全部只读，可复现本报告结论）

```powershell
# 租户隔离实测（数据面 OK）
#   登录 → GET /api/projects（23/24 条，无 tenant=2 的 project 2）
#          GET /api/projects/2 → 404
# 管理面无租户（静态）
Select-String -Path spring-api\src\main\java\com\opensca\api\system\UserAdminService.java -Pattern 'FROM sys_user|UPDATE sys_user'
# → :58 无 where / :345 WHERE id = ?

# 有/无 tenant_id 的表
docker exec -i opensca-mysql mysql -uopensca -p*** -D opensca -e "SELECT TABLE_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND COLUMN_NAME='tenant_id'"

# 审计动作分布（看有没有 LOGIN / CREATE_SCAN）
docker exec -i opensca-mysql mysql -uopensca -p*** -D opensca -e "SELECT action,COUNT(*) FROM audit_log GROUP BY action ORDER BY 2 DESC"

# 备份现状
Get-Content backups\backup.log -Tail 20
Get-ScheduledTask | ? { $_.TaskName -like 'OpenSCA*' } | Select TaskName,State
docker exec opensca-minio du -sh /data

# 指标出口 / 安全头
Invoke-WebRequest http://127.0.0.1:9000/actuator/prometheus   # 404
Select-String -Path nginx.conf -Pattern 'listen 80|#\s*listen 443'

# 回滚可用性
docker images opensca/spring-api --format "{{.Tag}}"
Get-Content ..\.deploy-state.json      # current/previous 与上面不一致即回滚不可用

# 注解覆盖率
#   全仓库 *Controller 统计：total=153 write=69 @RequirePermission=25 @NoPermissionRequired=18 AdminGuard=14
```

---

## 11. 一句话总结（给决策者）

**这是一个工程质量明显高于一般 demo 的单租户产品**（回滚 SQL 齐全、CI 真跑、fail-closed 写得到处都是、租户隔离在业务层是真做了），
**但它的"平台化"部分（管理面多租户、租户开通、审计可信度、备恢复、传输加密、对外合规文书）还停留在自用试验台水平。**
以"单客户、内网、独立部署、我方运维"的形态交付 **可行**；
以"多租户 SaaS / 可审计 / 有 SLA 的数据托管"的形态交付 **不可行**，上表 5 项阻断必须先清。
