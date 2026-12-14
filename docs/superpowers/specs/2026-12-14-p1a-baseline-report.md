# P1a · 合规基线暴露（scanner / Spring / 前端）实施报告

日期：2026-12-14
范围：scanner（Python）+ Spring（Java）+ web（React）
结论：**三个已存在的合规模板（`dbll_v2` / `financial_2024` / `basic`）现在可以通过 HTTP 拿到，
并且前端可以按基线切换控制项与合规判定。不改基线内容，不改变任何「不传基线」的既有行为。**

背景（已核实、未改动）：`opensca_scanner/opensca_scanner/core/compliance/compliance_baselines.json`
里已有三条基线，`ComplianceChecker.list_baselines()` 早已实现，但没有 HTTP 端点；
`GET /compliance/controls` 固定构造默认 `ComplianceChecker()` 并读旧 YAML 映射；Spring 与前端
都没有基线参数。

代码提交：

| 提交 | 内容 |
|---|---|
| `8350a921` | `feat(scanner)`: controls 支持 baseline + `/compliance/baselines` + check 透传 |
| `3419d5dc` | `feat(api)`: 控制器透传 baseline、代理 `/compliance/baselines`、400 透出 |
| `dda9ea70` | `feat(web)`: 合规中心基线选择器（控制项与判定同基线联动） |

（本报告所在的 docs 提交在其后，不参与代码行为。）

---

## 一、逐项改动

### scanner

**1）`GET /compliance/controls` 接受可选 `baseline`（query）**

`opensca_scanner/opensca_scanner/service/fastapi_app.py:1643`

- `baseline: str = ""`；**缺省分支保持原有实现原封不动**（`checker.load_mapping()` → 旧
  `dbd_mapping.yaml`，字段、顺序、中文严重度标签都不变）。
- 显式传入时走 JSON 基线：`checker.check([], baseline_id=baseline)` 取该基线的控制项，
  `status` 固定 `未覆盖`（端点语义是「定义列表」），严重度用同一张映射表转中文
  （`_COMPLIANCE_SEVERITY_LABELS`，`fastapi_app.py:1599`）。
- 未知 id → **400**，detail 形如
  `未知的合规基线: xxx；可用基线: dbll_v2, financial_2024, basic`
  （`_require_known_baseline`，`fastapi_app.py:1614`）。
  为什么必须显式拒绝：`ComplianceChecker.check()` 对未知基线**静默回退**到旧 YAML 映射，
  不校验的话用户传错 id 会拿到一份「看起来正常」但不属于该基线的控制项。
- `?baseline=`（空串）等价于不传，不会被当成未知 id。

**2）新增 `GET /compliance/baselines`**

`fastapi_app.py:1632`，直接映射 `list_baselines()`，响应模型新增
`ComplianceBaselineItem`（`service/schemas.py:138`）：`{id, name, description}`，
按 JSON 文件顺序返回三条。

**3）`/compliance/controls` 响应模型不变**

`ComplianceControlItem` 未加字段（`schemas.py` 只新增了 `ComplianceBaselineItem`）。
带基线的分支显式传 `evaluation_items`/`status`/`severity`，`matched_rules` 用默认空列表，
输出字段集合与旧路径完全一致（测试里对字段集合做了断言）。

**4）`/compliance/check/{scan_id}` 支持同一基线（约束允许的「只透传」范围）**

`fastapi_app.py:1690`：新增 `baseline: str = ""`。

- 缺省：`checker.check(stored_findings)`，与改动前逐行一致；
- 显式：先校验 id（未知 → 400），再 `checker.check(stored_findings, baseline_id=baseline)`。
  判定逻辑、统计口径、`overall_status` 全部未动，只换了控制项集合。

### Spring

**4）`ComplianceController`**

`spring-api/src/main/java/com/opensca/api/compliance/ComplianceController.java`

- `:43` `/controls` 增加 `@RequestParam(name="baseline", required=false)`，
  经 `withBaseline()` 拼 query；**缺省/null/空白 → 路径原样**。
- `:54` 新增 `GET /baselines`，`scanner.getList("/compliance/baselines")` 原样代理。
- `:66` `/check/{scanTaskId}` 同样接受并透传 `baseline`（否则前端无法让判定与列表同基线）。
- `:80` `withBaseline()` 用 `UriUtils.encodeQueryParam(..., UTF_8)` 编码，不做字符串拼接注入。

**5）非法基线 → 可读 400（不包装成 500）**

`ScannerBusinessClient.execute()`（既有实现，未改动）对 `HttpStatusCodeException` 保留上游
状态码与响应体（截断 300 字符）转 `ResponseStatusException`；控制器不吞异常。因此扫描服务的
400（含「可用基线: ...」）会原样到达浏览器。该行为由新测试
`ScannerBusinessClientErrorTest` 与 `ComplianceControllerTest#上游非法基线_400_原样上抛且原因可读`
双重锁定。

### 前端

**6）`ComplianceCenter.jsx` 基线选择器 + 联动**

原先整页是 `mockControls` 静态数据，从未调用任何合规接口。现在：

- `web/src/api/client.js:866` 新增 `fetchComplianceBaselines()`；
  `fetchComplianceControls(baseline)`（`:871`）与 `checkCompliance(scanId, baseline)`（`:877`）
  只在基线非空时拼 `?baseline=`，保持既有调用方行为不变。
- `ComplianceCenter.jsx:38` 导出 `latestCompletedScanId(tasks)`：从 `/scans` 列表里挑 id 最大的
  `COMPLETED` 任务作为「本次判定」的对象（页面没有扫描选择器，见「关注点」）。
- 挂载时拉基线（`:62`），默认选中第一条；基线变化重载控制项（`:93`）**并**按同一基线重跑
  合规判定（`:107`）——两个请求使用同一个 `baseline` 变量，不存在列表与判定串基线。
- 表格状态来自判定结果，按 control id 合并到定义列表；无判定时全部显示 `未覆盖`。
- 选择器用 MUI `Select`（页面既有风格），切换时先 `setCheck(null)` 清掉旧判定，避免旧基线的
  状态短暂挂在新列表上。

**7）基线描述展示**

选择器右侧 `data-testid="baseline-description"`（`ComplianceCenter.jsx:165`）实时显示
`description`，并用一行小字说明当前是「已按当前基线判定的扫描」还是「暂无可判定的已完成扫描」。

---

## 二、缺省参数兼容性（为什么是 byte-identical）

| 层 | 不传 baseline 时的行为 |
|---|---|
| scanner `/compliance/controls` | 走**原来那段代码**：`load_mapping()` + 同一张 severity 映射。没有新增分支，也没有改用 JSON 基线 |
| scanner `/compliance/check` | `checker.check(stored_findings)` 单参调用，与改动前完全一致 |
| scanner `/compliance/baselines` | 新端点，不影响旧端点 |
| Spring `/controls` | `baseline == null` → `withBaseline` 返回原路径 → `getList("/compliance/controls")`，与旧代码同一字符串 |
| Spring `/check` | 同上，路径仍是 `"/compliance/check/" + scannerTaskId` |
| web API 层 | 基线为空 → 不产生 query string，URL 与旧版一致（`fetchComplianceControls()` 仍可无参调用） |
| web 页面 | 页面本身是重写（原来只有 mock），首个请求默认 `dbll_v2`；这是产品行为变化，见「关注点」 |

一个必须说清的现状：**缺省不是「等价于 dbll_v2」**。`ComplianceChecker` 默认 `baseline_id="dbll"`
在 JSON 里不存在，于是静默回退到旧 `dbd_mapping.yaml`（控制项 id 也是 8.1.1–8.1.6，但名称是
「身份鉴别 / 访问控制 …」）。需求要求「缺省 = 当前行为」，所以保留了这个映射；`?baseline=dbll_v2`
才会返回 `compliance_baselines.json` 里的「供应链安全策略 …」。两者的 id 前缀都是 `8.1.`。

---

## 三、测试输出（三道门禁）

### scanner

```
python -m pytest opensca_scanner/tests/ -q
=========== 1969 passed, 1 skipped, 1 warning in 129.03s (0:02:09) ===========
```

改造前基线：`1959 passed, 1 skipped`；新增 `tests/test_compliance_api.py` 10 个用例：

- 缺省 → 旧 YAML 映射（id 列表 `8.1.1–8.1.6`、首项「身份鉴别」、字段集合与 `未覆盖` 状态）
- `?baseline=` 空串 == 不传
- `dbll_v2` → 6 项、全部 `8.1.` 前缀、首项「供应链安全策略」、严重度「高危」
- `financial_2024` → 8 项、`F` 前缀；`basic` → 5 项、`B` 前缀
- 未知 id → 400 且 detail 含三个合法 id
- `/compliance/baselines` → 3 条，key 恰为 `{id,name,description}`
- `/compliance/check`：缺省 6 项 + 旧 id；`financial_2024` → 8 项 `F`；未知 id → 400

`ruff check` 三个改动/新增文件：All checks passed。

### Spring

```
mvn -B -ntp test   （JAVA_HOME=_tools\jdk-21.0.13.1+2，TMP/TEMP=spring-api\target\tmp）
[WARNING] Tests run: 559, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS
```

改造前基线 551 run / 0 failures / 4 skipped；新增 8 个：

- `ComplianceControllerTest`（7）：不传基线路径不变、传基线拼 `?baseline=`、空白视为缺省、
  `/baselines` 代理、check 不传/传基线、上游 400 原样上抛且原因含三个合法 id
- `ScannerBusinessClientErrorTest`（1）：上游 400 → `ResponseStatusException(400)` 且保留可读原因

均为纯 JUnit 5 + Mockito + AssertJ（无 Spring 上下文）。

### 前端

```
cd web
npm run typecheck      → 通过（无输出）
npx eslint src         → ✖ 10 problems (0 errors, 10 warnings)，exit 0
npx vitest run         → Test Files 57 passed, Tests 455 passed
npm run build          → ✓ built in 25.45s（dist 已重建）
```

改造前 449 个测试；新增 `src/test/ComplianceCenter.test.jsx` 6 个：

- `latestCompletedScanId` 取 id 最大的 COMPLETED，空列表返回 `''`
- 默认选中第一条基线：controls 与 check 都收到 `dbll_v2`，描述文案正确
- 选择器渲染恰好三个选项「等保 2.0 / 金融行业 / 基础评估」
- 切换到「金融行业」：`fetchComplianceControls('financial_2024')`、
  `checkCompliance(11, 'financial_2024')`、列表换成 `F1`、描述含 `JR/T 0197-2024`
- 无已完成扫描：不调用 check，展示「暂无可判定的已完成扫描」
- 基线接口失败：展示可读错误

ESLint 10 个 warning 全部是仓库既有的 `react-hooks/exhaustive-deps`（不在本次改动文件里）；
另外删掉了 `eslint-suppressions.json` 中 `ComplianceCenter.jsx` 的 `no-unused-vars` 抑制——
重写后该抑制失效，不删会让 `npx eslint src` 以退出码 2 失败。

---

## 四、部署注意

- **scanner**：源码是 live mount（`./opensca_scanner/opensca_scanner:/app/opensca_scanner:ro`），
  但 Python 模块已在进程内导入，**必须重启容器**才会加载新端点/新参数。
- **Spring**：编译进 jar，**必须重新构建镜像/jar**，只重启旧进程不会生效。
- **web**：容器挂 `web/dist`；`npm run build` 已执行，dist 已更新（dist 被 gitignore，
  不进提交，靠构建产物部署）。

---

## 五、关注点 / 遗留

1. **`/compliance/check` 现在可以带 baseline**（此前不支持）。本次按「只透传」实现：
   显式基线先校验再 `checker.check(findings, baseline_id=...)`，判定逻辑与统计未变。
   前端已把同一个 baseline 传给它，因此列表与判定不会串标准。
2. **缺省语义不是 `dbll_v2`**：不传基线仍是旧 YAML 映射（`dbll` 默认在 JSON 里不存在 → 回退）。
   这是为了满足「缺省 byte-identical」；如果产品希望缺省走 `dbll_v2`，需要单独决策（会改变
   现有 `/compliance/controls` 的响应内容）。
3. **`BASELINE_REGISTRY` 里的 `dbll` / `financial` 是死 id**：JSON 中实际是 `dbll_v2` /
   `financial_2024`。本次把「合法 id」定义为 `list_baselines()` 的返回值，因此不接受这两个别名
   （传了会 400 并列出真正的三个 id）。是否加别名属于产品决策，未擅自加。
4. **前端「per-scan」的对象是自动选的**：页面没有扫描选择器，本次取 `/scans` 里最近的
   `COMPLETED` 任务。多扫描/指定扫描的体验需要后续加扫描选择器；另外该请求依赖 `scan:view`
   之外的默认放行（`/api/scans` 当前无 `@RequirePermission`），若未来收紧权限，页面会降级为
   「无判定」而不是报错（已 catch）。
5. **合规详情页（`/compliance/:controlId`）仍是 mock**，且不感知基线；本次只按要求改中心页，
   详情页的数据接线与基线传递留给后续批次。
6. **`GET /compliance/controls` 带基线时 `evaluation_items` 为空**：JSON 基线控制项本身没有该字段，
   不是丢失，接口按模型默认返回 `[]`。
7. 测试中 `check` 端点的用例用最小 `_storage` 桩（monkeypatch），不触碰真实扫描产物。
