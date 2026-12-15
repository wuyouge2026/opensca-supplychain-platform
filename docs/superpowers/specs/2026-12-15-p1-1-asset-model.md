# P1-1：让资产层可信 —— 资产模型补齐与漏洞聚合修正

- 日期：2026-12-15
- 范围：仅后端 `spring-api/`；未触碰 `web/`、`opensca_scanner/`。
- 迁移：新增 **V31**（`V31__asset_assessment.sql`）及回滚脚本
  `src/main/resources/db/rollback/V31__asset_assessment.rollback.sql`。

## 1. 问题 A：资产漏洞数按 component_name 跨项目错误聚合

### 修复前（证据，`AssetService#listAssets` / `#getAsset`）

```sql
(SELECT COUNT(*) FROM finding f
  WHERE f.component_name = a.name
    AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS vulns,
(SELECT COUNT(*) FROM finding f
  WHERE f.component_name = a.name
    AND f.severity IN ('critical','CRITICAL')
    AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)) AS critical,
```

问题：谓词只有「组件名 + 租户内任意项目」。同一租户下每个名为 `log4j-core` 的资产
都会拿到整个租户的同名漏洞总数（审计实测：某个资产显示 63，而其所属项目的真实值是
17 / 11 / 35 之一）。列表与详情两处查询都受影响。

`grep component_name = a.name` 在 `spring-api/` 中只命中 `AssetService` 的 4 处
（list 两个子查询 + get 两个子查询），均已修正。

### 修复后（列表与详情使用同一组谓词）

```sql
WHERE (f.asset_id = a.id
       OR (f.asset_id IS NULL
           AND f.project_id = a.project_id
           AND f.component_name = a.name))
  AND f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
```

- **主谓词** `f.asset_id = a.id`：组件级 finding 入库时已由 V26 显式关联
  （osv-scanner / trivy / ai_malicious 等）。
- **legacy 回退**：仅对 `f.asset_id IS NULL` 的存量发现按
  `f.project_id = a.project_id AND f.component_name = a.name` 归属。
- **租户谓词**保留作纵深防御。
- 文件级发现（semgrep / code-clone / secret / trivy-config / provenance）`asset_id`
  合法为 NULL 且没有组件名，不会被归到任何资产。

### 真实数据旁证（只读查询，未改动运行中的库）

- 资产 153 条；
- 无 owning project 的资产 0 条；project.tenant_id 为空的资产 0 条；
- 已带 `asset_id` 的 finding 853 条；已关联 finding 中 `component_name <> asset.name` 的 0 条。

## 2. 问题 B：资产模型缺少评估字段

`V31` 之前 `SHOW COLUMNS FROM asset` 只有：
`id, project_id, name, version, ecosystem, purl, license, created_at, updated_at`。

### 新增字段与允许值

| 字段 | 类型 | 默认值 | 允许值 / 说明 |
|---|---|---|---|
| `asset_type` | `VARCHAR(32) NOT NULL` | `COMPONENT` | `COMPONENT` / `SYSTEM` / `APPLICATION` / `SERVICE` / `OTHER` |
| `criticality` | `VARCHAR(16) NOT NULL` | `MEDIUM` | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |
| `owner` | `VARCHAR(120) NULL` | `NULL` | 负责人，可空，最长 120 字符 |
| `tenant_id` | `BIGINT NOT NULL` | 无 | 资产归属租户，只从所属项目派生；对任何租户 API 均不可作为请求字段 |

校验口径（`AssetService`）：

- 枚举输入 trim + 转大写后校验；`null`/空白回落默认值 `COMPONENT` / `MEDIUM`；
- 非法 `assetType` → `IllegalArgumentException("资产类型不合法: ...（允许值: ...）")`；
- 非法 `criticality` → `IllegalArgumentException("资产重要性不合法: ...（允许值: ...）")`；
- `owner` trim 后空串视为 NULL；超过 120 字符 → 可读 `IllegalArgumentException`；
- `ApiExceptionHandler` 已把 `IllegalArgumentException` 映射为 HTTP 400，`message` 即上述文案。

## 3. 迁移 V31 与回滚

### 迁移顺序（`V31__asset_assessment.sql`）

1. `ALTER TABLE asset` 新增 `asset_type / criticality / owner`（初始 `tenant_id` 可空）；
2. 从 owning project 回填：
   ```sql
   UPDATE asset a JOIN project p ON p.id = a.project_id
   SET a.tenant_id = p.tenant_id
   WHERE a.tenant_id IS NULL;
   ```
3. 孤儿资产保护：project 缺失或 `project.tenant_id` 为空的行，在现有租户隔离查询中
   本来就不可见。为避免 `NOT NULL` 因历史脏数据失败且不丢数据，将其回填为哨兵值 `0`
   （`tenant.id` 自增从 1 开始，0 不对应任何真实租户，对所有租户 fail-closed 不可见）。
4. `ALTER TABLE asset MODIFY COLUMN tenant_id BIGINT NOT NULL;`
5. 新增索引：`idx_asset_project_name (project_id, name)`、`idx_asset_tenant (tenant_id)`。

不建 `tenant` 外键（哨兵 0 没有 tenant 行；资产归属由服务层按 project 校验）。
迁移不删除任何现有数据。

### 回滚（`V31__asset_assessment.rollback.sql`，手工执行）

按新增物相反顺序：

1. `DROP INDEX idx_asset_tenant`、`DROP INDEX idx_asset_project_name`；
2. `DROP COLUMN tenant_id` → `owner` → `criticality` → `asset_type`。

回滚会丢失人工维护的评估字段与租户归属，脚本头部给出备份 SQL
（`CREATE TABLE asset_assessment_backup_v31 AS ...`）并提醒先回退代码再执行。

## 4. API 契约（给前端）

现有端点与权限不变，`@RequirePermission("asset:edit")` 仍在 create/update/delete 上。

- `GET /api/assets`（可选 `customerId`）：`List<AssetDto>`
- `GET /api/assets/{id}`：`AssetDto`
- `POST /api/assets`：请求体 `UpsertAssetRequest`
- `PUT /api/assets/{id}`：请求体 `UpsertAssetRequest`
- `DELETE /api/assets/{id}`

请求体字段：

```json
{
  "projectId": 101,
  "name": "lodash",
  "version": "4.17.20",
  "ecosystem": "npm",
  "purl": "pkg:npm/lodash@4.17.20",
  "license": "MIT",
  "assetType": "COMPONENT",
  "criticality": "HIGH",
  "owner": "张三"
}
```

响应新增字段（既有字段不变）：

```json
{
  "assetType": "COMPONENT",
  "criticality": "HIGH",
  "owner": "张三",
  "vulns": 2,
  "critical": 1,
  "score": 35
}
```

- `assetType` / `criticality` 可省略或传空，缺省分别回落 `COMPONENT` / `MEDIUM`；
- 枚举大小写与首尾空白被容忍并规范化后落库；
- 请求体**不接受** `tenantId`，服务端只从当前会话租户作用域与 project 归属派生；
- 非法枚举/超长 owner → 400（`message` 为可读中文）；项目不属于当前租户 → 403；
  跨租户资产读取/更新/删除 → 404（列表则不可见）。

### 租户正确性

- 列表：`customerScope.projectFilter(customerId, "a.project_id")` 保持
  `a.project_id IN (SELECT id FROM project WHERE tenant_id = ? [AND customer_id = ?])`；
- 详情：`WHERE a.id = ? AND a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)`；
- 创建/更新：`assertProjectInTenant` 校验目标项目属于当前租户，随后
  `tenant_id = tenantScope.requireTenantId()` 写入；
- 扫描同步：`INSERT INTO asset (... tenant_id ...) VALUES (?, (SELECT tenant_id FROM
  project WHERE id = ?), ...)`，从 owning project 派生，不接受外部输入；
- 更新时也把 `tenant_id` 重算为当前租户作用域值（项目也在当前租户内）。

## 5. 测试与验证

新增/调整测试（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文）：

- `AssetServiceAssessmentTest`（11 条）：创建/更新评估字段持久化与规范化、缺省值、
  非法枚举 400 文案与异常映射、`getAsset` 字段映射、跨租户读取 404/列表为空、
  跨租户项目写入被拒绝、更新绑定租户值。
- `AssetAssessmentMigrationTest`（6 条）：V31 列定义/枚举默认值、tenant_id 回填与
  NOT NULL、孤儿哨兵、索引、脚本不删数据且含回滚指针；回滚删除顺序与不删数据。
- `AssetServiceSyncTest`：SQL 断言更新为 `f.asset_id = a.id` / `f.asset_id IS NULL` /
  `f.project_id = a.project_id` / `f.component_name = a.name` 且每个子查询各出现两次；
  扫描插入断言带 `tenant_id` 派生。
- `AssetServiceTenantIsolationTest`（Testcontainers）：插入资产时补 `tenant_id`。
- 既有 DTO 构造测试随新增字段更新：`CopilotToolsTest`、
  `CopilotActionServiceBatch3Test`；`CopilotActionService` 创建资产的 9 参请求显式传
  `null, null, null`（走默认值）。

测试输出：

- 目标用例：`AssetAssessmentMigrationTest` 6/0/0、`AssetServiceAssessmentTest` 11/0/0、
  `AssetServiceSyncTest` 9/0/0（共 26 run / 0 failures）。
- 全量：`mvn -B -ntp test` → **791 run / 0 failures / 4 skipped / BUILD SUCCESS**
  （基线 774，新增 17 条）。
- `AssetServiceTenantIsolationTest` 本机因 Testcontainers 无法连接 Docker named pipe
  （`npipe:////./pipe/docker_engine is not listening`）被 `disabledWithoutDocker` 跳过
  3 条；这是环境限制，不是用例失败。

## 6. 已知关注点 / 后续

1. `createAsset` 仍允许 `projectId == null`，但随后 `getAsset` 按 project 租户过滤会
   404 并回滚事务；该行为与修改前一致，未在本任务扩大范围。
2. legacy 回退按 `(project_id, component_name)` 匹配，不含 version；同一项目同名多版本
   资产在 finding 尚未回填 `asset_id` 时可能共享 legacy 计数。入库路径已显式写入
   `asset_id`，剩余量由 V26 回填消除。
3. `tenant_id` 无 `tenant` 外键；孤儿资产用哨兵 0。当前生产库只读核对为 0 条孤儿，
   后续如需收紧可先清理哨兵行再加外键。
4. 迁移脚本未在真实 MySQL 上自动执行（按约定不执行数据库变更、未重启容器）；SQL 文本
   由迁移单测锁定，部署时由 Flyway 执行 V31。
