# 扫描引擎可勾选（per-engine selection）— 后端实施报告

日期：2026-12-14
范围：scanner（Python）+ Spring（Java）
契约来源：`docs/superpowers/specs/2026-12-14-per-engine-selection-design.md`
（缺省 / null = 不变；`[]` = 400；未知引擎名 = 400 并列合法值）

结论：**8 个引擎可勾选，缺省行为与改造前逐字一致**。scanner 全量测试
1957 passed / 1 skipped / 0 failed（改造前基线 1942 passed / 1 skipped / 0 failed），
Spring 533 run / 0 failures / 4 skipped（基线 514 + 新增 19）。

代码提交：`8d9de198 feat(scan): 扫描引擎可勾选（per-engine selection）后端实现`
（本文件随实现一起提交；此提交号由该提交自身生成，故在本文件的后续小提交中补记。）

---

## 一、scanner（Python）

### 1. `ScanEngine` 增加 `enabled_engines` 与 `is_engine_enabled`

- `opensca_scanner/opensca_scanner/cli/scan_engine.py:422`：构造参数
  `enabled_engines: set[str] | list[str] | None = None`（**默认 None**，老调用方一行不改）。
- `.../cli/scan_engine.py:510-513`：构造期校验并归一化（`validate_enabled_engines`），
  非法值在扫描开始前就抛错，而不是跑到一半才发现引擎名写错。
- `.../cli/scan_engine.py:515-528`：`is_engine_enabled(name)`；实现就是
  `self.enabled_engines is None or name in self.enabled_engines`——**None 恒 True**。

### 2. 请求模型增加 `enabled_engines` 并做契约校验

单一事实源：新增 `opensca_scanner/opensca_scanner/core/engine_selection.py`

- `:23` `SELECTABLE_ENGINES`（8 个：trivy / semgrep / depreach / osvscanner / dast /
  provenance / code_clone / zizmor）；
- `:38` `InvalidEngineSelectionError(ValueError)`；
- `:56` `format_engine_selection_error()`（空数组 / 未知名的可读文案，含合法值串）；
- `:84` `validate_enabled_engines()`（None 原样返回；非空才规范化；否则抛错）。

两个入口模型都挂同一个字段与校验器（scanner 有两条扫描入口，Spring 走的是内部那条）：

- 公开 API `/api/scan`：`opensca_scanner/opensca_scanner/service/schemas.py:86-92`
  `enabled_engines: list[str] | None = None` + `field_validator`。
- 内部 API `/api/internal/scanner/tasks`（Spring 调用）：`.../service/scanner_models.py:96-102`
  `ScannerTaskCreateRequest.enabled_engines` + 同一个 `field_validator`。

HTTP 状态码：FastAPI 对请求体校验失败默认 422，而契约要求 **400**。为此在
`opensca_scanner/opensca_scanner/service/fastapi_app.py:138-155` 注册了一个
`RequestValidationError` 处理器：**只**在该错误的 `loc` 含 `enabled_engines` 时返回
400（detail 为可读文案），其余校验错误保持默认 422——不顺手改掉全局错误码语义。

### 3. 八个 Stage 的 `should_run()` 追加引擎勾选

`.../core/engine_stages/external_engines.py`：

| Stage | 行 |
|---|---|
| trivy | :23 |
| semgrep | :74 |
| depreach | :125 |
| osvscanner | :169-171 |
| dast | :269 |
| provenance | :349-351 |
| zizmor | :437 |

`.../core/engine_stages/inline_stages.py`：code_clone `:28-30`。

其它阶段（`secret` / `jelly` / `misconfig` / `iast` / `fuzzing` / `dast_precheck`）**不动**：
它们不在契约的 8 项清单里，仍由各自既有开关控制。`guarddog` 依约不做勾选
（它只有声明、没有 Stage）。

### 4. 请求值透传到 `ScanEngine`

- 公开链路：`.../service/fastapi_app.py:822` `enabled_engines=req.enabled_engines`。
- 内部链路（Spring → scanner）：`.../service/scanner_runtime.py:111` 同名字段透传。
- 任务恢复路径无需改动：`_request_from_scan_record` 按 `ScanRequest.model_fields`
  重建请求，新字段随 `request_data`（`model_dump()`）自动持久化与恢复。

---

## 二、"缺省 = 行为不变" 的保证（file:line）

这一条是本次改造的唯一红线，用四层保证：

1. **字段默认 None**：`schemas.py:86`、`scanner_models.py:96` 都是
   `= None`；不传 / 传 null 时模型里就是 None。
2. **校验器不把 None 变成列表**：`engine_selection.py:84-96` 第一分支
   `if value is None: return None`——显式保留"未指定"语义（换成全量列表会改变
   `is_engine_enabled` 的判定路径）。
3. **`is_engine_enabled(None)` 恒 True**：`scan_engine.py:528`
   `self.enabled_engines is None or name in self.enabled_engines`。因此八个 Stage 的
   `should_run()` 在未指定时等价于原来的单一环境判断——新增的
   `and self.engine.is_engine_enabled(...)` 恒为 True，不改变任何布尔结果。
4. **Spring 侧 null 不被物化**：`ScanEngines.normalize(null)` 返回 null
   （`ScanEngines.java:54-56`），Controller / Service 原样透传到
   `ScannerClient.ScannerTaskRequest.enabled_engines`（`ScannerClient.java:125`），
   JSON 体里是 `"enabled_engines": null` → scanner 侧 Pydantic 得到 None。

测试层面由 `opensca_scanner/tests/test_engine_selection.py`
`TestAbsentFieldKeepsExistingBehaviour`（4 条）与
`ScannerClientTest#createTaskShouldSendNullEnabledEnginesWhenAbsent` 钉住。

---

## 三、Spring（Java）

### 6. `ScanController` 接受 `enabledEngines`

- multipart 入口 `spring-api/.../scan/ScanController.java:106-108` javadoc **明确选型**：
  **重复参数**（`enabledEngines=trivy&enabledEngines=semgrep`）是规范形态；单值里带
  逗号也会被拆开兼容，但不建议依赖。参数声明在 `:135`，校验+归一化在 `:143`
  （`ScanEngines.normalize`），结果进 `CreateScanRequest`（`:197`）。
- JSON 入口 `CreateObjectScanRequest` 增加 `enabledEngines` 数组字段（`:209`），
  在 `:172` 先校验（非法值在 Controller 就抛 `IllegalArgumentException`）。

### 7. `ScannerClient.ScanRequest` / `ScanService` 透传

- 仓库里该 record 的实际名字是 `ScannerClient.ScannerTaskRequest`；新增末尾字段
  `enabled_engines`：`spring-api/.../scanner/ScannerClient.java:125`。
- `ScanService.createTask` / `createObjectTask` 把请求里的列表交给
  `createAndDispatch`（`ScanService.java:164`、`:180`）；`createAndDispatch` 在
  `:604` 统一 `ScanEngines.normalize(...)`（幂等），并在构造扫描请求时透传
  （`:669`）。
- 非法值语义：`ScanEngines.normalize` 抛 `IllegalArgumentException`，由既有
  `ApiExceptionHandler.badRequest`（`.../common/ApiExceptionHandler.java:43-46`）
  转成 **400** 且 body 是同一段可读文案——不是 500。而且校验发生在建任务/调
  scanner 之前（`ScanServiceEngineSelectionTest` 用 `never()` 钉住），不会留下
  "已建任务 + 坏参数"的中间态。

合法值名单在 Java 侧只有一份：`spring-api/.../scan/ScanEngines.java:27-35`
（与 Python `SELECTABLE_ENGINES` 同名同序；`guarddog` 不在其中，测试已断言）。

---

## 四、测试

### scanner（`python -m pytest opensca_scanner/tests/ -q`）

- **改造前基线（未改任何代码时跑）**：
  `1942 passed, 1 skipped, 1 warning in 302.98s`
  → 本机基线的 **0 failures**，任务描述里"~8 个既有失败"未复现（无需 stash 归因：
  改造前就是全绿，改造后仍是 0 failed）。
- **改造后**：`1957 passed, 1 skipped, 1 warning in 235.53s`
  （1942 + 新增 15；新增用例全绿）。
- 新增文件 `opensca_scanner/tests/test_engine_selection.py` 覆盖：
  - 缺省 → 8 个 Stage 仍全跑；`enabled_engines is None`；`is_engine_enabled(...)` 全 True；
  - 只传 `["trivy"]` → trivy True，其余 7 个 False；
  - 环境具备但未勾选 → 不跑（勾选独立于环境）；
  - `[]` → 拒绝；未知 `nope` / `guarddog` → 拒绝且文案含全部合法值；
  - 两个请求模型（公开 / 内部）都拒绝非法值；
  - `RequestValidationError(loc=...enabled_engines)` → 400 且 detail 可读。
- 既有测试全绿（含 `test_engine_stages.py`、`test_engine_stage_wiring.py`、
  `test_scan_plumbing.py`、`test_service.py` 等直接构造 `ScanEngine`/StageContext 的用例）。

### Spring（`mvn -B -ntp test`，JDK 21）

- 结果：`Tests run: 533, Failures: 0, Errors: 0, Skipped: 4` → `BUILD SUCCESS`
  （给定基线 514/0/4 + 新增 19 条 = 533，失败数为 **0**）。
- 新增/扩展（纯 JUnit 5 + Mockito + AssertJ，**无 Spring 上下文**）：
  - `ScanEnginesTest`（7）：null 恒 null、顺序保留、逗号拆分、去空白去重、
    空拒绝、未知名拒绝并列合法值、guarddog 不可选。
  - `ScanControllerEngineSelectionTest`（5）：multipart 透传 / 缺省 null /
    未知名在 Controller 即 400；JSON 入口透传 / 空选择拒绝。
  - `ScanServiceEngineSelectionTest`（5）：透传到 `ScannerTaskRequest.enabled_engines`
    （顺序一致）、缺省 null、归一化、未知名/空在选择前失败且不调 scanner、不建任务。
  - `ScannerClientTest` 扩展 2 条：body 里 `"enabled_engines":["trivy","semgrep"]`；
    缺省时 `"enabled_engines":null`（不是 `[]`）。

---

## 五、顾虑 / 明确没做的事

1. **scanner 的 400 只针对 `enabled_engines` 一个字段**：全局把请求校验错误从 422 改
   400 会波及其它接口，故用字段级判定。该处理器只有单元测试（直接构造
   `RequestValidationError`），没写 TestClient 级集成测试——`fastapi_app` 导入即建
   存储/worker，起 HTTP 级测试会带来环境副作用，收益不抵成本。
2. **`docker/api-deploy/rootfs/app/opensca_scanner/**` 是部署覆盖层里的旧副本**，
   不会随源码自动更新；本次未改（任务范围是 `opensca_scanner/` 源码）。若本次要上
   镜像，需要按该 Dockerfile 的约定把这些变更文件同步进 rootfs。
3. **前端未改**（独立批次）。两个创建入口都已在后端接受该参数：multipart 用重复参数，
   JSON 用数组，前端二选一即可；空选择前端也应先拦（契约验收项 9）。
4. **勾选只作用于 8 个 Stage**。`secret`/`jelly`/`misconfig`/`iast`/`fuzzing` 仍由既有
   开关控制——这是 spec 的明确范围，不是遗漏；`guarddog` 无 Stage 所以不暴露勾选
   （与 `toolInventory` 误标一起另行记录，本次不"顺手修"）。
5. **`ScanEngine(enabled_engines=...)` 在构造期抛 `InvalidEngineSelectionError`**：
   既有调用方都不传该参数，不受影响；直接构造引擎并传非法值的调用方会看到
   `ValueError`（而不是静默全跑）。
6. **Celery 旧链路**（`service/celery_app.py`）不经过请求模型，也不接受开关，
   本次未接线：它本来就固定全量，行为与"未传字段"一致。
