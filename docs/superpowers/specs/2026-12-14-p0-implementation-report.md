# P0 实施报告：风险与资产建立显式关联（`finding.asset_id`）

日期：2026-12-14
设计：`docs/superpowers/specs/2026-12-14-p0-finding-asset-link.md`
状态：**已完成**（后端 551 / 0 失败，前端 449 / 0 失败 + 构建通过）

## 一句话结论

`finding.asset_id` 已落地：迁移 V26 建列/索引/`ON DELETE SET NULL` 外键并按两条规则幂等回填；
扫描入库解析同一套规则写入；`GET /findings?assetId=` 可按资产取风险；资产详情页改用它。
**`asset_id` 为 NULL 是语义，不是缺失**：文件/配置/密钥类发现与歧义发现一律留空。

## 逐项改动

### 1. `V26__finding_asset_link.sql` + 回滚

`spring-api/src/main/resources/db/migration/V26__finding_asset_link.sql`

- `ALTER TABLE finding ADD COLUMN asset_id BIGINT NULL AFTER project_id;`
- `ALTER TABLE finding ADD KEY idx_asset (asset_id);`
- `ALTER TABLE finding ADD CONSTRAINT fk_finding_asset FOREIGN KEY (asset_id) REFERENCES asset(id) ON DELETE SET NULL;`
- 回填两条 `UPDATE`，**都带 `WHERE f.asset_id IS NULL`**（幂等，不覆盖人工/后续入库的值）：
  1. 精确：`project_id + name + version` 全等，且子查询 `COUNT(*) = 1`；
  2. 收窄：仅 `component_version = ''` 时按 `project_id + name`，且同名资产 `COUNT(*) = 1`。
- 头部注释按 V23/V24/V25 风格：为什么需要、为什么可空、NULL 的语义、为什么 SET NULL、
  为什么先建索引再加外键、`-- 回滚脚本：见 …` 指针。

`spring-api/src/main/resources/db/rollback/V26__finding_asset_link.rollback.sql`：删外键 → 删索引 → 删列，
顺序写了原因（MySQL 错误 1553），并明确「**数据丢失**」与备份表
`finding_asset_id_backup_v26` 的建法，另注明必须先回退代码（否则 `Unknown column 'f.asset_id'`）。

### 2. `FindingDto`

`spring-api/.../finding/FindingDto.java`：在 `projectId` 之后加 `Long assetId`（与 DB 的
`AFTER project_id` 对齐），其余字段顺序不动。Javadoc 写明 NULL 语义。仓库里 6 处以位置传参构造
`FindingDto` 的测试（AiServiceTest / CopilotServiceTest / CopilotToolsTest / RemediationDraftServiceTest /
CopilotActionServiceConfirmTest / CopilotActionServiceProposeTest）同步补了 `null`。

### 3. `FindingService.listFindings`

- 新增 6 参重载 `listFindings(projectId, severity, status, scanTaskId, customerId, assetId)`；
  原有 5 参、4 参、3 参重载保留并委托（`CopilotTools` / `CopilotActionService` 等 7 处调用点零改动）。
- `assetId != null` 时追加 `AND f.asset_id = ?`；**既有过滤与分页口径不变**
  （项目归属 / 客户 / 任务 / severity / status 全保留，`ORDER BY f.created_at DESC` 不变）。
- `SELECT` 与 `findingMapper()` 读 `f.asset_id`（`getFinding` 的 SELECT 也补了这一列）。
- 不叠加额外的 project 归属校验：可见范围已由 whereClause 的项目/任务口径限定，
  临时扫描（无项目）的发现也可能关联到资产，再筛一次会把它们挡掉。

### 4. 入库解析 `assetId`

`FindingService#resolveAssetId`（`ingestFindings` 的 INSERT 第 3 个参数）：

- 与 V26 回填**逐条等价**：有 version → `project_id + name + version` 且恰好 1 条；
  缺 version → `project_id + name` 且恰好 1 条；其余 NULL。
- `projectId == null`（临时扫描）或组件名为空 → 直接 NULL，不查库。
- 查询用 `ORDER BY id LIMIT 2`：只需区分 0 / 1 / 多条。
- `catch (DataAccessException)` → `log.warn`（带堆栈，点名 projectId/组件/版本）并返回 NULL，
  **发现照常入库**；`inserted + relinked` 计数与去重语义完全未动。

### 5. Controller

`FindingController.list` 增加 `@RequestParam(required = false) Long assetId`，透传给 service。

### 6. 前端

- `web/src/api/client.js`：`fetchFindings` 支持 `filters.assetId` → `GET /findings?assetId=`。
- `web/src/pages/AssetDetail.jsx`：`fetchFindings({ assetId })` 取代「拉全量 + 按 componentName
  字符串过滤」。**复用原有表格渲染**，没有第二张表；空态文案写明「只有组件级风险会关联到资产；
  文件、配置、密钥类发现不归属任何资产」——把 NULL 语义显式告诉用户。
- 新增 `web/src/test/AssetDetail.test.jsx`（3 例）：按 `{ assetId: '7' }` 调用、渲染行与计数、
  空态文案。

## 「绝不猜」是怎么被强制住的

| 层面 | 措施 |
|---|---|
| SQL 精确规则 | 除 `(project_id,name,version)` 全等外，还要求 `COUNT(*) = 1`。库里**没有**该唯一约束（实测重复组 0 只说明当前数据干净），多条命中一律 NULL，不按 id 挑 |
| SQL 精确规则 | 要求 `f.component_version <> ''`：`''=''` 不是精确匹配，否则「同名多版本」的资产会被当成精确命中（当前有 8 个 `asset.version=''`） |
| SQL 收窄规则 | 仅 `component_version=''` 时启用，且同名资产 `COUNT(*) = 1`；同名多条留 NULL（当前歧义实测 0 例，规则不依赖这个 0） |
| 代码 | 两个查询都 `LIMIT 2` 后判 `size() == 1`；`0 → null`、`>=2 → null`；无 project / 无组件名直接 null |
| 外键 | `ON DELETE SET NULL`：删资产后风险保留并退化为「非组件级」，不悬空、不跟着删 |
| 测试 | `FindingAssetLinkTest` 逐条钉住：0 命中→NULL、2 条同名→NULL、精确命中 2 条→NULL、临时扫描不查库→NULL；`FindingAssetLinkMigrationTest` 钉住两条规则的 `COUNT(*) = 1`、`asset_id IS NULL`、version 门槛、SET NULL、回滚顺序 |

## 回填实测（预期 vs 实测）

**方法**：不直接改动开发库（`opensca`）——它被容器里的 Spring Boot 以 Flyway 管理，手工执行 V26
会让下次启动因 `Duplicate column 'asset_id'` 失败。做法是把 `asset` / `finding` 复制进
`opensca_v26probe`，对**迁移原文**执行，跑完即删；开发库结构未变（`asset_id` 列仍为 0）。

前置事实复核（全部与设计一致）：`finding` 1675 行、`component_name` 空 0 行、
`component_version` 空 881 行、`asset` 的 `(project_id,name,version)` 重复组 0、
`finding.project_id` 无 NULL、`asset` 中 `version=''` 有 8 个。

| 指标 | 设计预期 | 实测 |
|---|---|---|
| 精确匹配（规则 1） | 852 | **794** |
| 收窄匹配（规则 2） | 59 | **59** |
| `asset_id` 非空合计 | 911 | **853** |
| 留空 | 764 | **822** |
| 歧义（同名多条） | 0 | **0** |
| `SHEEP.yaml` / `Cargo.toml` | NULL | **NULL** |
| 重跑幂等 | 不变 | **一致（853 / 822）** |

**差异原因（重要，建议据此修正设计文档的验收数字）**：911 = 852 + 59 把同一批行算了两遍。
把 1675 行按"有没有 version / 有没有同名资产"切开，实测是：

- 有 version 的 **794** 行：全部按项目内 `(name, version)` 精确命中（规则 1）。
- 无 version 的 **881** 行：**822** 行完全没有同名资产（文件/配置类，留 NULL）、
  **59** 行有且仅有 1 个同名资产、**0** 行有 2 个以上（所以当前没有歧义要处理）。
- 这 59 行里有 **58 行**恰好也与 `version=''` 的资产全等（`asset` 里 8 个空版本资产），
  于是它们既被算进设计的"精确 852"，又被算进"收窄 59"——**重叠 58 行**。
- 两条规则都要求唯一，同一行不可能同时写两个 asset_id，因此**上限只能是 853**；
  直接数一次「存在同名资产的 finding」也是 **853**。

也就是说：规则 1 带 version 门槛后 794 + 59 = 853，与旧口径 852 + 1 的**结果集完全相同**
（那 58 行改由规则 2 命中，且命中的是同一个资产——因为同名唯一）。
设计文档里的 `764` 同样是减法得来的（1675−852−59），实测「无同名资产」应为 **822**。

其它实测项（探针库）：

- 删掉被 59 条风险关联的资产后：`finding` 总数仍 1675、这 59 行的 `asset_id` 变 NULL、无悬空引用
  → `ON DELETE SET NULL` 生效；`ON DELETE SET NULL` 不删风险（验收项「删资产后风险不丢」）。
- 回滚脚本执行后：外键 / `idx_asset` / `asset_id` 均消失，`finding` 仍 1675 行。
- 回填重跑一次 → 数字不变（幂等）。

## 测试输出

后端（`spring-api`，`JAVA_HOME=…\jdk-21.0.13.1+2`，`TMP/TEMP=spring-api/target/tmp`）：

```
mvn -B -ntp test
[INFO] Running com.opensca.api.finding.FindingAssetLinkMigrationTest
[INFO] Tests run: 6,  Failures: 0, Errors: 0, Skipped: 0
[INFO] Running com.opensca.api.finding.FindingAssetLinkTest
[INFO] Tests run: 12, Failures: 0, Errors: 0, Skipped: 0
[INFO] Running com.opensca.api.finding.FindingServiceDedupeTest
[INFO] Tests run: 8,  Failures: 0, Errors: 0, Skipped: 0
[INFO] Running com.opensca.api.finding.FindingListScopeTest
[INFO] Tests run: 3,  Failures: 0, Errors: 0, Skipped: 0
[WARNING] Tests run: 551, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS   (MAVEN_EXIT=0)
```

基线 533 → **551（+18 = 6 静态迁移断言 + 12 服务/入库用例）**，0 失败、4 跳过不变。

前端（`web`，`TMP/TEMP=web/.cache/tmp`）：

```
npm run typecheck   → exit 0
npx eslint src      → exit 0（0 errors，10 条既有 warning，均为历史文件）
npx vitest run      → Test Files 56 passed / Tests 449 passed（+3）
npm run build        → ✓ built in 27.42s（exit 0）
```

## 部署与运维注意

1. **开发库还没应用 V26**（`asset_id` 列不存在），运行中的 `opensca-spring-api` 仍是旧镜像。
   重新构建镜像并启动时由 Flyway 自动执行 V26；顺序上不会破坏旧代码（旧代码不读该列）。
   若某个环境曾**手工**执行过 V26，必须补 `flyway_schema_history` 记录，否则启动即 `Duplicate column`。
2. 前端 `web/dist` 已重建（nginx 容器挂载），旧容器刷新页面即可看到新的资产风险列表。
3. 回滚顺序：回退代码 → 重启服务 → 执行 rollback 脚本；脚本删列会丢关联（可先按注释建备份表）。

## 关注点 / 遗留

1. **设计文档的 911 / 764 应改成 853 / 822**（差 58，见上）。验收项按实测数字判。
2. `(project_id, name, version)` 在 `asset` 上**没有唯一约束**，只有数据干净。本次已在两条规则里
   显式做唯一性判定，所以脏数据不会导致乱挂；但若后续要建唯一约束，需先排查历史数据。
3. 入库侧解析对同一批扫描里的重复组件会重复查库（每条 finding 一次，最多 2 次查询）。
   当前量级（单次扫描数百条）可接受；若成为热点，可加一层「(projectId,name,version) → assetId」
   的请求内小缓存，但**不能跨请求缓存**（资产会被改名/删除）。
4. 复扫改挂（去重命中）只更新 `scan_task_id`，不改 `asset_id`：这是刻意保留既有去重语义
   （不改动去重行为）。历史行由 V26 回填兜底；若某资产在两次扫描之间改名，旧行仍指向原资产——
   这是"显式关联"的应有行为，不是缺陷。
5. `resolveAssetId` 只捕获 `DataAccessException`（SQL 层失败）。MySQL 语句级失败不会废掉事务，
   因此"查询失败 → NULL 且继续入库"成立；换 PostgreSQL 时语句级失败会 abort 事务，届时需要
   改为独立事务或先查后写。
6. 未接入 `FindingDto.assetId` 的消费方（除资产详情页外）暂未使用该字段；资产级风险聚合/加权
   属于后续 P1/P2，本次不做。
