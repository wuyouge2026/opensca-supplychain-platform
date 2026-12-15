# A3 合规历史扫描持久化判定实施报告

日期：2026-12-15
范围：`opensca_scanner/`（新增端点与测试）、`spring-api/`（合规查询改读持久化 finding）、本文档
结论：**`GET /api/compliance/check/{scanTaskId}` 不再依赖扫描服务内存结果库 `_storage`。Spring 从自己的 `finding` 表读取该任务持久化的发现，调用扫描服务新增的 `POST /compliance/check-findings` 完成判定，历史扫描可重新得到合规结果；原 `GET /compliance/check/{scan_id}` 保持不动。**

---

## 一、改动清单

### 1. scanner

- `opensca_scanner/service/schemas.py`
  - 新增 `ComplianceCheckFindingsRequest`：`findings: list[dict]`（默认空列表）、`baseline`、`project_name`、`scan_id`。
- `opensca_scanner/service/fastapi_app.py`
  - 新增 `POST /compliance/check-findings`，请求体即上述 schema。
  - 逐条用现有 `_finding_dict_to_object` 转成 `Finding`，用现有 `_resolve_baseline` 解析基线（未知基线 400 并列出可用 id；`dbll`→`dbll_v2`、`financial`→`financial_2024` 别名继续有效），调用 `ComplianceChecker.check(findings, baseline_id)`。
  - 抽出 `_build_compliance_check_response(findings, baseline=, project_name=, scan_id=)` 供 GET/POST 共用，保证返回字段与统计/整体状态逻辑完全一致（`ComplianceCheckResponse`：project_name、scan_id、controls、compliant_count、partial_count、non_compliant_count、uncovered_count、total_count、overall_status）。原 `GET /compliance/check/{scan_id}` 仅改为调用该共用函数，原有 404、未完成扫描、基线透传行为不变。
  - `findings` 数量上限 `_MAX_COMPLIANCE_CHECK_FINDINGS = 10_000`；超限抛 `HTTPException(400)`，detail 为可读文案：`findings 数量超过上限: <实际> > 10000`。空 `findings` 合法，返回全部控制项 `未覆盖`。
  - `_finding_dict_to_object` 的输入兼容性收紧：严重度优先 `severity_raw`，缺失时回退 `severity`（Spring 传入的原始 `raw_json` 是 JSONRenderer 形状，只有 `severity`）；`rule_id` 与 `extra_data` 对 `None`/空值安全。
  - 未改动 `ComplianceChecker.check()` 的匹配逻辑、基线数据或响应模型必填字段。
- `opensca_scanner/tests/test_compliance_api.py`
  - 新增 `TestComplianceCheckFindings` 6 个用例：POST 与 GET 同 findings 响应一致；持久化 `raw_json` 形状（仅 `severity`）驱动符合/不符合；基线别名等价；未知基线 400；空 findings 全未覆盖；超上限 400 且文案可读。

### 2. Spring

- `spring-api/src/main/java/com/opensca/api/compliance/ComplianceService.java`
  - 构造器增加 `JsonSupport`（用于解析 `raw_json`）。
  - 新增 `findingsPayloadForTenant(long scanTaskId)`：读取任务（租户内）→ 读取该 `scan_task_id` 下的 `finding` 行 → 构建 scanner 请求体 `{findings, project_name, scan_id}`。
  - 任务查询与原有 `scannerTaskIdForTenant` 复用同一个私有 `tenantTaskRow` / `SCOPED_TASK_SQL`（避免出现第二条未按租户限定的任务查询）；`scannerTaskIdForTenant` 行为保持（仍返回扫描服务侧任务 id，不存在/跨租户抛 `NotFoundException`）。
  - finding 查询：`SELECT rule_id, severity, source, raw_json FROM finding WHERE scan_task_id = ? ORDER BY id LIMIT 10000`（上限常量 `MAX_COMPLIANCE_FINDINGS = 10_000`，与 scanner 侧一致，直接以常量写入 SQL，无外部拼接）。
  - 行转换：优先使用 `JsonSupport.readMap(raw_json)` 得到的原始 Finding 字典；`raw_json` 为空/空白/非法/空对象时退回最小字典 `{rule_id, severity, extra_data: {source}}`，保留 `extra_data.source` 匹配路径。
- `spring-api/src/main/java/com/opensca/api/compliance/ComplianceController.java`
  - `GET /api/compliance/check/{scanTaskId}` 改为调用 `findingsPayloadForTenant`，仅当 `baseline` 非空时写入请求体的 `baseline` 字段（缺省不写，扫描服务沿用默认基线），然后 `scanner.postMap("/compliance/check-findings", payload)` 并原样返回响应。
  - 任务不存在或跨租户仍由服务抛 `NotFoundException` → 404；未新增未限定租户的查询。
- 测试（纯 JUnit 5 + Mockito + AssertJ，无 Spring 上下文）
  - `ComplianceControllerTest`（9 个用例）：新增/更新用例覆盖新端点调用、从持久化载荷构建请求、baseline 请求体透传、空白 baseline 不写入、任务不存在/跨租户 404 且不调用扫描服务；原 controls/baselines/上游 400 用例保留。
  - 新增 `ComplianceServiceTest`（5 个用例）：`raw_json` 优先使用；`raw_json` 缺失回退列值；`raw_json` 不可解析回退列值；租户限定 SQL 参数为 `(scanTaskId, tenantId)` 且任务不存在抛 `NotFoundException`、不会继续查 finding；finding 查询带任务 id 与 `LIMIT 10000`。

---

## 二、新 payload 上限

- **scanner**：`POST /compliance/check-findings` 单次请求最多 **10,000** 条 findings；`findings` 数量 `> 10,000` 返回 400，detail：`findings 数量超过上限: N > 10000`。
- **Spring**：从 `finding` 表最多读取 **10,000** 行（`LIMIT 10000`），保证发给 scanner 的数组不超过其上限。
- 选择依据：覆盖正常项目全量历史发现，同时避免外部载荷放大控制项匹配的 CPU/内存开销；两侧取同一数值，避免 Spring 合法读取却必被 scanner 400 拒绝。
- 空数组是合法输入：返回该基线全部控制项，状态均为 `未覆盖`。

---

## 三、租户隔离如何保持

1. `findingsPayloadForTenant` 第一时间调用 `tenantScope.requireTenantId()`（未登录/无租户 fail-closed 拒绝）。
2. 任务查询使用与既有 `scannerTaskIdForTenant` 相同的 scoped SQL：

   ```sql
   SELECT st.scanner_task_id, st.project_name
   FROM scan_task st
   WHERE st.id = ?
     AND st.project_id IN (SELECT id FROM project WHERE tenant_id = ?)
   ```

   参数为 `(scanTaskId, tenantId)`；任务不存在、属于其他租户、或历史 `project_id` 为空时均捕获 `EmptyResultDataAccessException`，统一抛 `NotFoundException("扫描任务不存在: " + scanTaskId)`，对外仍是原来的 404，不泄露跨租户资源是否存在。
3. 只有任务在当前租户内校验通过后，才以该 `scan_task_id` 读取 finding 行；不存在按任务 id 全表读取的路径。
4. 请求体的 `scan_id` 使用已校验任务的 `scanner_task_id`，`project_name` 使用该任务持久化的项目名，响应与历史 GET 的口径保持一致。
5. 测试显式断言任务查询 SQL 含 `st.id = ?` 与 `st.project_id IN (SELECT id FROM project WHERE tenant_id = ?)`，且参数为 `(7L, 3L)`；跨租户（空结果）分支不会触发 finding 查询。

---

## 四、测试输出

### scanner

TDD 红灯：新增 6 个 POST 用例在实现前 6 failed / 16 passed，失败均为 `404 {"detail":"Not Found"}`（端点尚未注册）。

门禁命令（TEMP/TMP 指向仓库 cwd 之外的临时目录，原因见“关注点”）：

```powershell
$env:TMP='D:\AI编程项目\供应链\.pytest_tmp_a3'
$env:TEMP=$env:TMP
.venv\Scripts\python.exe -m pytest opensca_scanner/tests/ -q
```

结果（基线 1976 passed / 1 skipped + 本次新增 6 个用例）：

```text
collected 1983 items
...
1982 passed, 1 skipped, 3 warnings in 233.60s (0:03:53)
```

定向测试输出：

```text
opensca_scanner\tests\test_compliance_api.py ... 22 passed
```

环境说明：本机 `.venv` 未安装项目 `pyproject.toml` 已声明的 `py7zr`（`test_upload_input_guards.py` 依赖），本次通过 `.venv` 内未提交的 `_global_py7zr_fallback.pth` 引用本机全局 Python 的 `py7zr` 后跑满门禁；未改代码、未提交该环境文件。另：`test_scan_guard.py` 会把当前 cwd 自动并入允许根，若 TEMP 位于仓库 cwd 之下会让“外部路径”用例失效，因此门禁把 TEMP 放到 `opensca` 上一级目录。

### Spring

TDD 红灯：测试先引用尚不存在的 `findingsPayloadForTenant` / 新构造器 / 上限常量，`mvn test` 在 testCompile 阶段失败（13 个编译错误，均为缺少新方法/新方法签名）；实现后转绿。

门禁命令与环境：

```powershell
$env:JAVA_HOME='D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:PATH="$env:JAVA_HOME\bin;$env:PATH"
$env:TMP='D:\AI编程项目\供应链\opensca\spring-api\target\tmp'
$env:TEMP=$env:TMP
mvn -B -ntp test
```

结果（基线 559 run / 4 skipped + 本次净增 7 个用例）：

```text
Tests run: 566, Failures: 0, Errors: 0, Skipped: 4
BUILD SUCCESS
```

定向测试输出（实现后）：

```text
Running com.opensca.api.compliance.ComplianceControllerTest
Tests run: 9, Failures: 0, Errors: 0, Skipped: 0
Running com.opensca.api.compliance.ComplianceServiceTest
Tests run: 5, Failures: 0, Errors: 0, Skipped: 0
```

---

## 五、部署注意

- **scanner**：源码为挂载/直接运行，未重新打包；修改的是运行中的 `opensca_scanner/service/fastapi_app.py` 与 `schemas.py`，**需要重启 scanner 服务**才能让 `POST /compliance/check-findings` 生效。
- **Spring**：修改的是 Java 源码，需重新编译打包 jar（如 `mvn -B -ntp package`）并重启 Spring 服务；仅重启旧 jar 不会包含本次改动。
- **`docker/api-deploy/rootfs` 中的 scanner 副本**：本次改动前该副本的 `service/fastapi_app.py` 与源码逐字节一致；本次修改了 `service/fastapi_app.py` 与 `service/schemas.py`，因此**离线部署副本已经落后，需要重新同步这两个文件**（如实际部署走 `docker/api-deploy/rootfs`）。本次**未**静默复制，留给后续同步提交处理；若部署直接挂载 `opensca_scanner/` 源码则不受此副本影响。

---

## 六、关注点 / 遗留

1. **10,000 上限会静默截断**：若历史任务持久化 finding 超过 10,000 条，Spring 只取前 10,000 条参与判定，可能少算部分规则命中，目前响应不提示截断。正常项目远低于上限；后续可考虑在载荷/响应中显式标识截断，或按规则聚合后再判定。
2. **回退字典只保留三个字段**：`raw_json` 缺失或非法时仅发送 `rule_id`、`severity`、`extra_data.source`。当前 `ComplianceChecker.check()` 只读取这三项，判定语义完整；若未来 checker 使用更多 `extra_data` 字段，需要先修复/回填 `raw_json`。
3. **`raw_json` 为空时 source 也为空**：`finding.source` 是 V18 的 `raw_json.extra_data.source` 生成列，若原始 `raw_json` 为空，回退路径无法补出来源；这是持久化数据本身缺失，不是本次引入。
4. **无项目历史任务仍 404**：本次按约定沿用原有 project→tenant 的 scoped SELECT，`scan_task.project_id` 为空的历史临时任务仍会被视为不存在（与改动前一致，fail-closed）。若需要让这类任务也能判定，应另行评估改用 `scan_task.tenant_id`（V4 已有列）并补迁移/测试；本次未扩大范围。
5. **严重度兼容**：scanner 转换器现同时接受 `severity_raw` 与英文 `severity`；若某些更早期数据的 `severity` 只有中文标签（如“高危”），它不会命中 `check()` 对 `critical`/`high` 的英文集合，仅按规则匹配走 `部分符合`。当前回调入库的原始 `raw_json` 来自 JSONRenderer，`severity` 为英文枚举，不受影响。
6. **离线部署副本差异**：见“部署注意”，`docker/api-deploy/rootfs` 尚未同步，若直接以该目录构建离线包会缺少新端点（Spring 调用会得到 404，继续报“扫描服务未找到对应资源”）。这是部署前必须完成的一步。
