# 方案 A「选择已上传制品」实现记录（2026-12-17）

## 需求

让用户上传过一次的制品免重复上传，直接再次发起扫描。全栈改动：`spring-api/` + `web/`；
不触碰 `opensca_scanner/`，不动 docker 镜像/容器。

## 数据源决策：scan_task 表 vs MinIO 列表

**选 scan_task 表**（`input_object_key LIKE 'uploads/%'`），不列 MinIO：

1. 业务语义齐全：一行任务已带 `project_id / project_name / source_object_name /
   input_object_key / status / created_at`——「上次扫描状态」「所属项目」这些展示字段
   MinIO 对象元数据里根本没有（只有大小/ETag/时间），要拿只能逐对象反查 scan_task。
2. 过滤与排序免费：租户、项目、文件名、最新优先都是表上的一条 SQL；列 MinIO 要
   `listObjects` 再按前缀归并，且列表端点还得处理分页标记。
3. 三条上传通道（multipart / 预签名直传 / Copilot 附件）都经由 `ScanService` 落
   `scan_task` 行，表是天然的反查点（`storeScanArtifact` 是唯一的键约定实现）。

代价（接受）：对象被存储生命周期策略清理后，表里仍有行。处理方式：列表阶段**不**
逐行 statObject（一页 20 条 = 20 次 MinIO 往返，首屏延迟不可接受），改为在
**创建任务时**单次 `statObject` 前置校验（`ScanService.requireUploadObjectExists`），
缺失直接 400 可读文案「所选制品已不存在于对象存储（可能已被清理），请重新上传:
&lt;objectKey&gt;」。前端收到该错误后展示原因并清除选中，回到全新上传——不静默重试。

租户隔离沿用本服务既有查询的惯例：`s.tenant_id = 当前会话租户`
（`TenantScope.requireTenantId()`）。任务直接归属租户（V4 迁移 + 插入时写入），
无项目的临时扫描同样可见。经 project 表 join 的租户过滤在本仓库 ScanService 无先例，
不引入第二种口径。权限与 `GET /api/scans` 相同（登录即可，无专用动作码——读端点）。

## 去重规则

同一 `input_object_key`（= 同一次上传的对象，被多次扫描）只保留一行，取**最新一次**：

```sql
SELECT s.input_object_key, s.source_object_name, s.project_id, s.project_name,
       MAX(s.id) AS last_scan_task_id,
       SUBSTRING_INDEX(GROUP_CONCAT(s.status ORDER BY s.id DESC), ',', 1) AS last_scan_status,
       MAX(s.created_at) AS uploaded_at
FROM scan_task s
WHERE s.input_object_key LIKE 'uploads/%' AND s.tenant_id = ?
GROUP BY s.input_object_key, s.source_object_name, s.project_id, s.project_name
ORDER BY last_scan_task_id DESC
LIMIT ?
```

- `MAX(id)` 是最新任务的 id（自增主键，单调）；状态用 `GROUP_CONCAT ... ORDER BY id DESC`
  取第一项 = 最新任务的状态（MySQL 8.4 支持 GROUP_CONCAT 内排序）。
- `uploaded_at` 是最新一次扫描任务的 `created_at`：对象首次上传即落任务行，这是表上
  最接近「上传时间」的字段（对象本身的 LastModified 不在库里）。
- GROUP BY 含 `source_object_name/project_id/project_name`：同一对象键的这些字段
  恒定（键由 `uploads/<bizId>/<fileName>` 决定），不会拆分去重组。
- 上限 20、可选 `q`（`LOWER(source_object_name) LIKE`）。无迁移、无新表。

## 端点

`GET /api/scans/recent-uploads?projectId=&q=`（`ScanController#recentUploads` →
`ScanService#recentUploads`），返回 `{ items: [RecentUploadDto] }`：

```
RecentUploadDto { objectKey, fileName, projectId, projectName,
                  lastScanTaskId, lastScanStatus, uploadedAt }
```

空列表返回 `{ items: [] }`（前端按 `items` 渲染空态）。

## UX

**Scan.jsx（扫描中心）**：上传表单上方加「或选择已上传的制品（免重复上传）」折叠区
（默认收起，不打扰首次上传者）。随当前选中项目变化重新拉取（`projectId: ''` = 全局）。
每项显示 文件名 · 项目 · 上次扫描状态；选中后：填充 `objectKey/sourceObjectName`、
文件上传区禁用（`pointerEvents: none` + 降透明度）、显示
「使用已上传制品：xxx」chip 与「清除」按钮。提交走 `createObjectScan`（JSON 入口）
——与全新直传同一条服务端路径，引擎/格式/配额行为完全一致；不调 `uploadFileDirect`。
提交按钮的可用条件从 `(!selectedFile && !projectPath)` 扩为 `(!selectedFile &&
!projectPath && !selectedUpload)`。

**AssetCenter.jsx（扫描弹窗）**：同一选择器，列表按弹窗「所属项目」过滤。附加一条
客户端守卫：选中的制品若属于别的项目，选中时即拦下（「项目归属不一致：该制品上次扫描
属于项目 X」），防止扫出的资产挂错项目。全新上传路径不变（200MB 预检保留，只作用于
文件通道）。成功闭环复用原逻辑（项目过滤切换 + 跳 `/scans/{id}`）。

## 对象存在性校验（创建时拦截）

`createObjectTask` 入口（Copilot 上传提案、JSON 直传登记、本方案三者共用的服务路径）
新增 `requireUploadObjectExists(inputObjectKey)`：单次 `statObject(bucket, key)`，
异常转 `IllegalArgumentException`（全局异常处理 → 400），消息只含对象键（MinIO SDK
的错误串带响应码/报文等实现细节，不透出）。校验失败发生在任何任务落库之前——不会
再产生「对象不存在 → scanner 派发失败 → 落一条 FAILED 任务」的噪音行。

## 测试

- 后端（纯 JUnit + Mockito，本仓库无 Spring MVC 基座）：
  `ScanServiceRecentUploadsTest`（7）——SQL 语义（租户 + uploads 前缀 + LIMIT 参数、
  projectId/q 追加条件）、mapper 列契约（mock ResultSet 钉列名）、未登录拒绝
  （`ForbiddenException`，不触库）、对象缺失 400 且不落库、对象存在放行（bucket/object
  断言）；`ScanControllerRecentUploadsTest`（3）——items 形状、参数透传、空列表。
- 前端（vitest + RTL）：`ScanRecentUploads.test.jsx`（7）——折叠区渲染与按项目拉取、
  全局拉取、选中禁用上传区 + chip、提交 createObjectScan 且零直传调用、清除恢复直传、
  对象缺失错误清除选中（不重试）、空态；AssetCenter.test.jsx 追加 5 个——弹窗选择器
  按项目拉取、选中跳过直传、清除恢复（200MB 预检保持）、后端拒绝展示并清除、归属
  不一致拦下。受影响的既有 mock 工厂补齐 `fetchRecentUploads` 导出
  （ScanCreatePermission / AssetCenter）。

## 测试输出（本轮实测）

- 后端全量：`mvn test`（JAVA_HOME=jdk-21.0.13.1+2）→
  **Tests run: 1048, Failures: 0, Errors: 0, Skipped: 4 — BUILD SUCCESS**
- 前端全量：`vitest run` → Test Files 77 passed（基线 76 + 新增 ScanRecentUploads.test.jsx）/
  **Tests 632 passed (0 failed)**（基线 620 + 新增 12 例）。门禁全绿，存量零回归
  （node_modules 曾处于损坏状态——pnpm 半截安装；按 package-lock 用 `npm ci` 复原后运行）。

# Copilot 工具接线（历史制品重扫）（2026-12-18）

## 需求

用户在 Copilot 里说「用我之前上传过的 DSRA-Go 重扫」时，扫描诊断助手因拿不到真实
objectKey 而只能拒绝（「旧对象键无法口头引用，请重新 📎 上传」）——方案的 A 端点已在，
但 Copilot 的 scan 角色没有取数面。本轮把它接成只读工具 `scans.recentUploads`，
仅后端（`spring-api/src/main/java/com/opensca/api/`），不触 `web/` 与 `opensca_scanner/`。

## 工具契约

- 名字：`scans.recentUploads`（线上名 `scans_recentUploads`，点号映射既有机制，无新映射）。
- 参数（均可选）：`projectId`（项目过滤；不带 = 当前租户全部项目的上传制品）、
  `q`（文件名片段，大小写不敏感包含匹配）。无必填参数——与 HTTP 端点的
  `required=false` 两个 Query 参数一致。
- 返回：`{ok, tool, data:{items:[{objectKey, fileName, projectId, projectName,
  lastScanStatus, uploadedAt}], count}}`；count ≤ 20（服务层 SQL LIMIT 20 + 工具侧
  `MAX_ROWS` 兜底再截一次）。行内**不回传** `lastScanTaskId`（本工具的唯一用途是取
  objectKey，任务 id 走 scans.recent / scan.diagnose），保持每行紧凑。
- 空态：`hint` 指引「点输入框左侧 📎 重新上传后说『请评估我刚上传的制品』」。
- 分派：`CopilotTools.execute` 新增 case → `scansRecentUploads`；**直接复用
  `ScanService.recentUploads(projectId, q)`**（与 `GET /api/scans/recent-uploads`
  同一条服务路径），不另写查询。

## 角色接线

`CopilotAgents`：`scan` 角色 tools 追加 `scans.recentUploads`
（`scan.diagnose, scans.recent, scans.recentUploads, projects.search`）；其余 9 个角色
**不**持有（提示长度与角色收敛考虑，测试逐角色断言为 false）。读工具无新权限——
scans 列表端点本就登录 + 租户隔离，服务层 `tenantScope.requireTenantId()` 在
Copilot 通道同样生效（TenantContext 由会话注入）。

scan 角色提示（focus）新增取数指引（两行）：

> 用户引用历史制品重扫（「之前上传过的 X 重扫」）时：先用 scans.recentUploads
> 按项目/文件名查到 objectKey，再逐字用它生成 scan.create.upload 提案
> （objectKey 必须来自本工具结果，禁止拼造）；查不到时引导用户 📎 重新上传。

并把原「口头引用的历史制品」拒绝指引收紧为「**scans.recentUploads 查不到**的制品」
——查得到就走工具，查不到才走重传教学。`scan.create.upload` 的 `statObject`
存在性前置校验不变：列表阶段不做对象存在性检查（N 次 statObject），键失效在
创建提案确认时 400 可读拦截——安全底限与方案 A 原设计一致。

## 安全说明（objectKey 只来自服务端查询）

- objectKey 的唯一合法来源是 `scans.recentUploads` 的返回行（服务端按租户查询
  scan_task 表产出）；提示词明确「禁止拼造」，动作层 `scan.create.upload` 的
  存在性校验兜底——拼造/已清理的键在提案确认时必然失败且可读。
- 租户隔离在服务层一次完成（`tenant_id = 当前会话租户`），工具层只做参数收敛与
  行裁剪，不绕过 scoping；服务异常经 execute 的统一 catch 转 `ok=false + 原因`，
  不向模型泄漏栈。
- 工具名 `scans.recentUploads` 内部名不含下划线，线上名映射保持单射
  （`CopilotToolNamesTest` 全量遍历钉住）。

## 测试（纯 JUnit + Mockito）

- `CopilotToolsTest`（新增 5 例 + 更新 1 例）：
  `scansRecentUploadsDelegatesToServiceAndPassesItemsThrough`（mock ScanService，
  verify 租户内调用签名 `recentUploads(7L,"app")`、objectKey 原文透传、行内无
  lastScanTaskId）、`…WithoutArgsQueriesTenantWide`（两参 null 透传）、
  `…CapsAtServiceLimit20`（30 条 mock 只回 20）、`…ServiceFailureIsReadable`、
  `…InDefinitionsWithTerseSchema`（定义存在、必填为空、描述含 objectKey）、
  `toolNamesMatchDefinitions` 更新（清单加 `scans.recentUploads`）。
- `CopilotAgentsTest`（改 1 + 新 2）：scan 角色 tools containsExactly 更新；
  `历史制品清单工具只属于scan角色`（scan=true，其余 9 角色逐个 false）；
  `scan角色提示包含历史制品重扫的取数指引`（focus 含 scans.recentUploads /
  scan.create.upload / 禁止拼造 / 重新上传）。
- `CopilotPromptSizeTest`：注释补批次⑤实测值（PROMPT_CAP 保持 12000 不变）。
- `CapabilityCenterControllerTest`：能力中心暴露的 copilotTools 总数 23 → 24
  （既有断言随清单更新）。
- TDD：先写测试跑 RED（9 失败：未知工具回退 / 角色清单不符 / focus 缺指引 /
  allows=false），实现后 GREEN。

## 测试输出（本轮实测）

- 后端全量：`mvn -B -ntp test`（JAVA_HOME=jdk-21.0.13.1+2）→
  **Tests run: 1158, Failures: 0, Errors: 0, Skipped: 4 — BUILD SUCCESS**
  （基线 1151 + 新增/更新 7：CopilotToolsTest 5 新 1 改、CopilotAgentsTest 1 新 1 改、
  CapabilityCenterControllerTest 1 改）。
- 提示长度（`CopilotPromptSizeTest` 打印）：scan **11471**（原 11192，+279：工具
  清单一行 + focus 指引）、risk 10251 / remediation 10250 / asset 10165 /
  report 10072（不变）——scan 距 12000 约 529 余量，无需提额。
