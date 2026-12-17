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
