# P2/P3 后端三特性实施报告（findings 分页统计 / 评分落库趋势 / 用户解绑）

日期：2026-12-15　范围：`opensca/spring-api`（仅后端；`web/`、`opensca_scanner/` 未动）

## Feature 1 — findings 服务端分页 + 统计

### 新端点与响应形状

**`GET /api/findings/search`** → `FindingSearchDto`

```json
{
  "items": [FindingDto...],   // 与 GET /api/findings 列表项形状一致（含 reviews/retests 时间线）
  "total": 57,                // 过滤后的总条数（COUNT 与取数共享同一 WHERE）
  "page": 1,
  "pageSize": 20
}
```

- 参数：`projectId / severity / status / scanTaskId / customerId / assetId`（与列表一致）+ 新增
  `keyword`（对 `title` / `component_name` 做大小写不敏感 LIKE 匹配，参数化无拼接）+ `page` / `pageSize`。
- 排序固定 `ORDER BY f.id DESC`。
- **分页语义（契约，选择夹取而非 400）**：`page` 1 起步，`<1` 或缺省按 1；`pageSize` 缺省 20、
  下限 1、**上限 200，超出夹取到 200**（风险中心是展示页，夹取比 400 对前端更友好）；
  `page` 超过末页时 `items` 为空列表、`total` 保留真实总数（且短路不发取数查询）。
- 响应里的 `page`/`pageSize` 是**归一化后**的实际生效值，前端可直接用做分页控件。

**`GET /api/findings/summary`** → `FindingSummaryDto`

```json
{
  "total": 13,       // 含已解决
  "open": 8,         // 未解决：status 不在 FIXED/FALSE_POSITIVE/WONT_FIX（大小写不敏感），
                     //   NULL/未知状态按未解决 fail-closed（与统一评分口径一致）
  "bySeverity": {"critical": 2, "high": 0, "medium": 0, "low": 0, "info": 1, "unknown": 5},
  "byStatus": {"OPEN": 3, "UNKNOWN": 5, "...": 0}
}
```

- `bySeverity` 六桶**恒齐全**；severity 未知/NULL 进 `unknown` 桶，不静默丢弃。
- `byStatus` 按状态 UPPER 归一化计数，NULL/空记 `UNKNOWN`。
- 参数仅 `projectId / customerId`（spec 口径）；租户过滤与预览扫描排除恒生效。
- 实现：一条 `GROUP BY f.severity, f.status` 查询取回计数，分桶在服务层
  （`FindingService.summarize`）完成——大小写归一 / unknown 桶 / 已解决剔除都在纯 JUnit 可测的
  代码里，与 `ProjectRiskScoreService.loadTechnical` 的防御性归类同风格。

### WHERE 复用与兼容性

- 列表/搜索/统计的过滤条件统一收敛到 `FindingService.buildFindingWhere`（租户/客户范围、
  scanTaskId-vs-projectFilter 分支、assetId、severity/status、keyword、preview 排除），三条查询
  不可能出现两套口径。
- **`GET /api/findings` 旧列表契约未动**：SQL 形状逐字保持（含 `ORDER BY f.created_at DESC`），
  其余调用方无感。
- 权限：两个新端点均未加 `@RequirePermission`（与列表端点一致）。
  `PermissionAnnotationCoverageTest` 只枚举**写端点**（POST/PUT/DELETE/PATCH），
  `FindingController` 的 26 个写端点基线未变，该测试原样通过。

### Feature 1 测试（`FindingSearchTest`，10 个）

默认分页/排序/预览排除、pageSize 夹取 200、超页空 items+total 保留、keyword 大小写不敏感
（SQL 与参数双向断言）、scanTaskId 分支沿用任务鉴权、跨租户任务 404、customer 过滤叠加；
summary 的已解决剔除 / 大小写不敏感 / unknown 桶 / 六桶齐全、租户与预览过滤、跨租户客户拒绝。

## Feature 2 — 统一评分落库 + 历史趋势

### V29 DDL（`V29__project_risk_score.sql` + 回滚）

```sql
CREATE TABLE project_risk_score (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  project_id BIGINT NOT NULL,
  score DECIMAL(5,2) NULL,
  level VARCHAR(32) NULL,
  basis VARCHAR(32) NOT NULL,
  technical_score DECIMAL(5,2) NULL,
  management_score DECIMAL(5,2) NULL,
  detail_json JSON NULL,
  computed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_prs_project (project_id, computed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

- **刻意不建 project 外键**：快照是历史事实，项目删除后评分历史仍是审计/复盘证据；
  级联删除会把趋势拦腰截断。孤儿快照无害——history 端点先按租户校验项目存在性，
  已删项目的历史返回 404，数据只留在库里供审计。
- 趋势折线要用的五个字段落成列（排序/过滤走索引 `idx_prs_project`），`detail_json` 只兜底完整载荷。
- 回滚脚本 `db/rollback/V29__project_risk_score.rollback.sql`（DROP TABLE，人工执行）。

### 落库行为（`ProjectRiskScoreService.persistSnapshot`）

- `getProjectRiskScore` 计算后、`basis != "NONE"` 时插一行快照（NONE 是"没数据"不是"零风险"，
  落进去会让新项目首次扫描前出现虚假空谷）。
- `detail_json` 为完整响应载荷的手工展开 Map：projectId/score/level/basis/weights/technical
  (score+counts+resolved+total)/management(score/scoreRate/assessmentId/conclusion/computedAt)/generatedAt。
  **为什么不用直接序列化 DTO**：DTO 含 `Instant`，直接序列化会把"能不能落快照"绑在注入的
  ObjectMapper 是否注册了 JavaTimeModule 上（单测里的 plain ObjectMapper 就会炸）；展开后全部
  是 JSON 安全类型，时间转 ISO-8601 字符串，任何 ObjectMapper 都能写。
- **单次 try/catch、失败不重试不上抛（log WARN）**：评分是用户正在等待的同步读请求，快照只是
  旁路产物——落库失败趋势少一个点，远好过评分接口 500；重试可能把一次点击放大成多次扫描周期。
  技术分/管理分按列宽落 `DECIMAL(5,2)`（technical 恒为 DTO 里的零值对象 → MANAGEMENT_ONLY 时落 0.00）。

### 历史趋势端点

**`GET /api/projects/{projectId}/risk-score/history?limit=`** → `ProjectRiskScoreHistoryDto`

```json
{"projectId": 42, "items": [{"score": 43.40, "level": "中风险", "basis": "BOTH",
  "technicalScore": 35.00, "managementScore": 50.00, "computedAt": "2026-12-01T10:00:00Z"}]}
```

- `ORDER BY computed_at DESC, id DESC`（id 兜底，同毫秒快照顺序确定）。
- `limit` 缺省 30、下限 1、**上限 200（超出夹取到 200）**。
- 租户校验与评分端点同口径：项目不存在/跨租户一律 404（不泄露存在性）；无快照返回空 `items`，不是错误。

### Feature 2 测试（`ProjectRiskScorePersistenceTest`，9 个）

BOTH/TECHNICAL_ONLY/MANAGEMENT_ONLY 各落一行（含 detail_json 内容断言）、NONE 不落、
落库抛异常时评分仍返回、history 默认 30 条/SQL 排序与租户限定、limit 夹取 200、空快照空 items、
跨租户 404。既有 `ProjectRiskScoreServiceTest`（12 个）原样通过（保留 2 参构造兼容旧调用）。

## Feature 3 — 用户-客户绑定：显式解绑

### 契约

`PUT /api/system/users/{id}` 请求体新增 **`clearCustomer`（Boolean）**，客户绑定三态：

| 传参 | 语义 |
|---|---|
| `customerId: 6` | 改绑到客户 6（校验租户归属，同今天） |
| `clearCustomer: true` | **解绑**：`sys_user.customer_id = NULL`；对未绑定用户幂等成功 |
| 两者都 null | 不修改绑定（原语义不变） |

- **`clearCustomer=true` 与 `customerId` 同时给 → 可读 400**（"clearCustomer 与 customerId 不能同时设置…"），
  先于任何校验/写入拒绝——两个参数对同一列意图矛盾，静默选一边会让操作员看到"成功"但结果不对。
- 解绑同改绑一样属于"修改客户绑定"：管理员不能对自己操作（自检分支已覆盖 clearCustomer）。
- 事务内单条 UPDATE 动态拼 `customer_id = NULL`（无参数位，无注入面）；审计 detail 新增
  `clearCustomer` 布尔值（解绑动作的显式证据，`customerId=null` 不代表解绑）。
- 旧签名/旧 DTO 构造器全部保留（7 参 update、6 参/5 参 UpdateUserRequest 简写），既有调用方零改动。

### Feature 3 测试（`UserAdminCustomerUnbindTest`，4 个）

解绑写 `customer_id = NULL`、clearCustomer+customerId 冲突 400 且零写入、未绑定用户幂等成功、
不能解绑自己。`UserAdminControllerTest` 的 service stub 同步为 8 参签名（唯一既有测试改动）。

## 测试输出（完整 gate）

```
mvn -B -ntp test  →  BUILD SUCCESS, EXIT=0
Tests run: 652+新增, Failures: 0, Errors: 0, Skipped: 4
```

新增测试：FindingSearchTest(10) + ProjectRiskScorePersistenceTest(9) + UserAdminCustomerUnbindTest(4) = 23 个，
全部先 RED（编译失败/断言失败确认）后 GREEN。环境：JDK 21（`_tools/jdk-21.0.13.1+2`），无 Spring 测试上下文，
纯 JUnit 5 + Mockito + AssertJ。

## Concerns / 后续

1. **快照量级**：每次打开项目详情都会计算并落一行快照（同一次查看 = 一行），高频刷新会产生
   较密的同值快照。趋势仍正确，但做"去抖"（如同分 5 分钟内只落一次）需要后续决策。
2. **MySQL JSON 列 + detail_json 全量**：单行 ~1-2KB，量级可接受；若将来快照量大可改存裁剪载荷。
3. **`pageSize` 夹取是契约选择**：若前端/网关更希望显式 400，改动点在
   `FindingService.searchFindings` 一处。
4. **`/search` 与 `/{id}` 路由**：Spring 精确路径优先（`/vex/export` 同款已验证），无冲突。
5. **V29 需要随发布执行**（Flyway 自动），回滚脚本人工执行；删表前确认不再需要评分历史。
6. **未部署 docker**（按指示留给 lead）；`PermissionAnnotationCoverageTest` / 旧列表契约 /
   不许触碰的方法与包均未改动。
