# 标准报告生成后端实现报告

日期：2026-12-15
对应规格：`docs/superpowers/specs/2026-12-15-standard-report-generation.md` §2.1（scanner + Spring 两半；前端由另一路完成）

## 改了什么

### 1. Scanner 内部渲染端点

- 新增 `opensca_scanner/opensca_scanner/service/routers/internal_report_render.py`
  - `POST /api/internal/reports/render`
  - 路由前缀 `/internal/reports`，经 `_api_router`（`/api`）挂载，沿用现有
    `internal_composite` / `internal_customer` 的挂载方式，并带 `require_internal_token`
    服务间凭据依赖（fail-closed）。
- 修改 `opensca_scanner/opensca_scanner/service/fastapi_app.py`：导入并挂载新 router。
- 新增 `opensca_scanner/tests/test_standard_report_route.py`（10 个用例）。

请求契约：

```json
{ "report": { /* 完整 Report 模型 dict，即 report.json 的内容 */ },
  "formats": ["html", "json"] }
```

实现要点：

- 校验顺序：负载非对象 → `formats` 缺失/空/非数组 → 未知格式（400 文案列出
  `html、json、pdf`）→ `report` 缺失或不是对象 → `Report(**payload)` 还原失败 → 400。
- 渲染复用既有 `HTMLRenderer` / `JSONRenderer` / `PDFRenderer`，不新写渲染逻辑；
  每个格式渲染到临时目录读取字节，再 base64 返回：
  `{files: [{format, filename, contentBase64}], failures: [{format, reason}]}`。
- 文件名固定为 `report.html` / `report.json` / `report.pdf`；格式列表去重且保持请求顺序。
- 单格式渲染异常只进 `failures`，继续渲染其余格式，整体仍 200。

### 2. Spring 标准报告生成端点

- 新增 `spring-api/src/main/java/com/opensca/api/report/ReportGenerationController.java`
  - `POST /api/projects/{projectId}/reports`，请求体 `{ "formats": ["html", "json"] }`。
- 新增 `spring-api/src/main/java/com/opensca/api/report/ReportGenerationService.java`。
- 修改 `ChecklistEngineClient`：新增 `renderStandardReport(report, formats)`，把
  `{report, formats}` POST 到扫描服务 `/internal/reports/render`（内部凭据 header
  沿用现有 `AuthInterceptor.INTERNAL_TOKEN_HEADER`）；4xx 转
  `IllegalArgumentException`（不重试），网络/5xx 重试一次后转 `IllegalStateException`。
- 修改 `AuditService`：新增动作常量 `STANDARD_REPORT_EXPORT`。
- 新增 `spring-api/src/test/java/com/opensca/api/report/ReportGenerationServiceTest.java`
  （12 个用例，纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文）。

流程与语义：

1. `tenantScope.requireTenantId()` 取当前租户；项目查询强制带租户约束：
   `SELECT name FROM project WHERE id = ? AND tenant_id = ?`，查不到 →
   `NotFoundException`（404，不区分不存在与越权）。
2. 最近一次已完成扫描：
   `SELECT id, business_task_id FROM scan_task WHERE project_id = ? AND tenant_id = ?
   AND UPPER(status) = 'COMPLETED' ORDER BY id DESC LIMIT 1`；没有 → 可读 400
   「该项目还没有已完成的扫描，无法生成报告」。
3. 取该扫描的 `report.json` 对象键：
   `SELECT object_key FROM report WHERE scan_task_id = ? AND name = 'report.json'
   ORDER BY id DESC LIMIT 1`；缺失 → 可读 400。用 MinIO `GetObjectArgs` 读取，
   `JsonSupport.readStream` 解析；读取/解析失败 → 可读 400（`IllegalArgumentException`）。
4. 调用 scanner `renderStandardReport(reportPayload, formats)`，`formats` 原样透传。
5. 对每个返回文件：base64 解码 → `putObject` 到
   `reports/standard/<tenantId>/<projectId>/<timestamp>.<ext>`（同扩展名重复时加 `-2` 等序号）
   → `INSERT INTO report (scan_task_id, business_task_id, name, format, object_key)`
   （`business_task_id` 沿用该扫描任务的编号，`assessment_id` 留 NULL）→ 返回新 `id`。
6. 审计：`auditService.record(null, AuditService.ACTION_STANDARD_REPORT_EXPORT,
   "project", projectId, detail)`，detail 含 projectId/scanTaskId/reportIds/formats/failures/totalBytes。
7. 返回 `{projectId, scanTaskId, reports: [{id, name, format}], failures: [{format, reason}]}`。

## 部分失败 / PDF 无 Playwright 的处理

- **Scanner**：`PDFRenderer` 构造时检查 Playwright；不可用时 `_available=false`。新端点检测到
  该标志后不调用 render，直接把 `{format: "pdf", reason: "当前环境未安装 Playwright，无法生成 PDF"}`
  放进 `failures` 并继续其它格式；整体仍 200，不会 500。PDF 渲染中其它异常也只进 `failures`。
- **Spring**：
  - scanner 返回的 `failures` 原样保留；返回的 `files` 逐个解码/写 MinIO/插库。
  - 单个文件 base64 解码失败、写对象存储失败或 INSERT 失败只记入该格式的 `failures`，其余成功
    格式照常登记（`@Transactional` 只在方法抛出时回滚，部分成功路径不抛）。
  - 如果请求的格式 scanner 既没给文件也没给失败项，Spring 补一条「扫描服务未返回该格式的渲染结果」
    到 `failures`，不静默当成功。
  - 全部请求格式均失败（`reports` 为空）→ 抛 502 `ResponseStatusException`，文案聚合各格式原因；
    未写入任何 report 行。
  - scanner 4xx → 原样转 400 可读文案；scanner 不可用/5xx → 502 可读文案。

## 测试输出

环境与命令：

```powershell
# scanner（Windows 默认临时目录对 Python 不可写时，指向可写目录；见"顾虑"）
$env:TMP='<可写临时目录>'; $env:TEMP=$env:TMP
$env:PYTHONDONTWRITEBYTECODE='1'
D:\AI编程项目\供应链\opensca\.venv\Scripts\python.exe -m pytest opensca_scanner/tests/ -q
# 新端点定向
D:\AI编程项目\供应链\opensca\.venv\Scripts\python.exe -m pytest opensca_scanner/tests/test_standard_report_route.py -q
```

- scanner 新端点定向：`10 passed`（html/json base64、未知格式 400、空 formats 400、
  缺 report 400、report 非法 400、PDF 不可用进 failures 且其它格式成功、仅 PDF 不可用返回空
  files + 可读 failures）。
- scanner 全量：`1994 passed, 1 skipped, 3 warnings in 230.06s`（exit 0，0 failures；
  含新增 10 个用例）。首次全量运行时因 Windows 用户临时目录不可用 + 当日 MinIO 备份占满 D:
  出现与本次改动无关的环境失败（`test_logging_setup` 子进程无可用临时目录，
  `test_scan_guard` 临时目录落到 cwd 内导致根目录判定失真，以及磁盘满）；清理本次测试产物、
  改用可写临时目录并释放磁盘空间后全量通过。
- Spring 新单测定向：

```bash
mvn -B -ntp -Dtest=ReportGenerationServiceTest test
# Tests run: 12, Failures: 0, Errors: 0, Skipped: 0 — BUILD SUCCESS
```

- Spring 全量门禁：

```bash
$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'; $env:TEMP=$env:TMP
mvn -B -ntp test
# Tests run: 581, Failures: 0, Errors: 0, Skipped: 4 — BUILD SUCCESS
```

## 环境备注

本机 Python 无法写入用户临时目录（`PermissionError`），`tempfile.gettempdir()` 会回落到
仓库 cwd，导致 `test_scan_guard` 的「越出根目录」用例与 `test_logging_setup` 子进程失败；
全量测试需显式设置 `TMP`/`TEMP` 到仓库外可写目录。另外运行期间当日
`backups/2026-12-15_110004/minio_data.tar.gz`（约 1.6 GB）曾占满 D:，由 lead 释放构建缓存后
恢复；测试后请留意磁盘空间。这不是代码问题。

## 顾虑

1. **HTML 单文件缺静态资源**：端点按契约只返回 `report.html` 的 base64，`HTMLRenderer`
   另复制到临时目录的 `assets/`（ECharts 等）不会随文件返回。若前端/下载只取该 HTML，
   离线打开时图表资源可能缺失；如需要应改为打包 zip 或把 assets 一并返回。
2. **MinIO 对象孤儿**：理论上一份文件的 `putObject` 成功但随后 `INSERT report` 失败且同批另有
   成功文件时，事务回滚不会清掉已上传对象（仅登记失败的格式项），对象存储可能残留无主对象。
3. **同毫秒对象键碰撞**：对象键用 `System.currentTimeMillis()` + 扩展名（重复扩展名加序号），
   同一项目同一毫秒并发两次生成且格式相同理论上可能撞 `report.object_key` 唯一约束；被撞的
   该格式会进 `failures`，不影响其它格式。极端并发下可改用 UUID/更高精度时间戳。
4. 本次改动未触碰 `web/`；前端由另一路提交。既有综合报告/检查表/客户报告端点未改语义
   （仅 `ChecklistEngineClient` 新增方法与 `AuditService` 新增常量）。
