# A1 · 合规基线拆分（等保通用要求 / 供应链安全专项）实施报告

日期：2026-12-15
范围：`opensca_scanner`（scanner 源码 + tests），未改 `spring-api/`、`web/`
结论：**两个标准已拆成两个 id 互不重叠的基线；不传 `baseline` 的行为保持旧 YAML 内容（等价于 `dengbao_general`）；`?baseline=dbll_v2` 改为产品自定义的 `SC.1–SC.6`；`dbd_mapping.yaml` 已删除，基线数据只剩 `compliance_baselines.json` 一份。**

代码提交：

| 提交 | 内容 |
|---|---|
| `7db95903` | `fix(compliance)`: 拆分等保通用要求与供应链专项基线，消除同 id 异义 |

（本报告所在的 docs 提交在其后，不参与代码行为。）

---

## 一、改动清单

| 文件 | 改动 |
|---|---|
| `opensca_scanner/opensca_scanner/core/compliance/compliance_baselines.json` | 新增 `dengbao_general` 基线；`dbll_v2` 更名并把控制项 id 改为 `SC.1–SC.6`；基线顺序调整为 `dengbao_general` 在首位 |
| `opensca_scanner/opensca_scanner/core/compliance/checker.py` | 默认基线改为 `dengbao_general`；`load_mapping()` 改为从 JSON 的 `dengbao_general` 读取；删除 YAML 依赖；模块 docstring 记录两套标准与 id 变更；`check()` 统一输出中文严重度标签 |
| `opensca_scanner/opensca_scanner/core/compliance/dbd_mapping.yaml` | **删除**（不再是第二份数据源） |
| `opensca_scanner/opensca_scanner/service/fastapi_app.py` | `/compliance/controls` 与 `/compliance/check/{scan_id}` 的缺省分支改为解析到默认基线后与显式基线走同一条 `check()` 路径；严重度统一中文标签；历史别名解析保持不变 |
| `opensca_scanner/tests/test_compliance_api.py` | 更新为新基线形状；新增回归测试（见下） |
| `opensca_scanner/tests/test_compliance.py` | 新增 1 个缺省 `check()` 中文严重度标签断言 |
| `opensca_scanner/tests/test_docx_renderer.py` | `dbll_v2` 控制项 id 断言从 `8.1.1` / `8.1.3` 改为 `SC.1` / `SC.3` |

## 二、新基线列表

`GET /compliance/baselines` 按以下顺序返回四条：

| 顺序 | id | name | 控制项数 | 控制项 id |
|---|---|---|---|---|
| 1 | `dengbao_general` | 等保 2.0 通用要求 | 6 | `8.1.1`–`8.1.6`（真实 GB/T 22239-2019 条款号） |
| 2 | `dbll_v2` | 供应链安全专项 | 6 | `SC.1`–`SC.6`（产品自定义，非 GB 条款号） |
| 3 | `financial_2024` | 金融行业 | 8 | `F1`–`F8`（未改） |
| 4 | `basic` | 基础评估 | 5 | `B1`–`B5`（未改） |

`dengbao_general` 的控制项内容（名称、描述、severity、related_rules、evaluation_items）逐项来自旧 `dbd_mapping.yaml` 的 `items`，id 仍为 `8.1.1`–`8.1.6`，名称仍为 身份鉴别 / 访问控制 / 安全审计 / 入侵防范 / 数据完整性 / 剩余信息保护。

## 三、无参 == `dengbao_general` 如何保证

1. `ComplianceChecker.__init__` 的默认 `baseline_id` 由已失效的 `"dbll"` 改为 `DEFAULT_BASELINE_ID = "dengbao_general"`。
2. `GET /compliance/controls` 不再保留单独的 `load_mapping()` 缺省分支；现在统一为：
   `resolved = _resolve_baseline(checker, baseline) or checker.baseline_id` → `checker.check([], baseline_id=resolved)`。
   缺省时 `_resolve_baseline` 返回空串，回落到 `checker.baseline_id`（即 `dengbao_general`），与显式传 `dengbao_general` 走完全相同的取数、字段构造与序列化路径。
3. `GET /compliance/check/{scan_id}` 同样统一为上述解析后再 `checker.check(stored_findings, baseline_id=resolved)`；缺省同样是 `dengbao_general`。
4. `load_mapping()` 保留原签名，内部改为读取同一份 JSON 的 `dengbao_general` 基线（默认 `mapping_path` 指向 `compliance_baselines.json`；路径不存在仍返回空列表，兼容旧测试）。
5. 严重度：`ComplianceChecker.check()` 统一把 JSON 的英文 severity 转成中文标签，HTTP `/controls` 与 `/check` 也保留中文标签；因此缺省输出与旧 YAML 路径一致（`高危/中危/严重/低危`），不会因为改走 JSON 而变成英文。
6. 测试钉死：
   - `test_no_baseline_bytes_equal_dengbao_general`：对两个 GET 响应做 `resp.content` 逐字节比较（`GET /compliance/controls` vs `?baseline=dengbao_general`）。
   - `test_check_without_baseline_bytes_equal_dengbao_general`：`/compliance/check/{scan_id}` 同样逐字节比较。
   - `test_check_without_baseline_uses_dengbao_general`：断言缺省 `/check` 返回 `8.1.1`–`8.1.6`、六项中文名称及旧 YAML 严重度标签序列。
   - `test_empty_baseline_param_behaves_like_absent`：`?baseline=` 仍等价于不传。

## 四、同 id 冲突如何防止

- 数据层：`dengbao_general` 只用真实 GB 条款号 `8.1.1`–`8.1.6`；`dbll_v2` 改用产品自定义 `SC.1`–`SC.6`，两套 id 完全不相交。
- 文档层：`checker.py` 模块 docstring 明确记录「只有一份数据源」「两套标准不要再合并」「dbll_v2 已从 8.1.x 改为 SC.x」。
- 测试层（新增回归测试）：
  - `test_dengbao_general_and_dbll_v2_ids_disjoint`：分别断言两个基线的 id 集合等于期望集合，并断言 `isdisjoint`。
  - `test_control_ids_unique_across_all_baselines`：遍历全部四条基线的控制项，断言所有 id 并集无重复（`len(all_ids) == len(set(all_ids))`）。
  - `test_dbll_v2_returns_supply_chain_controls_with_product_ids`：断言 `dbll_v2` 的 id 恰为 `SC.1`–`SC.6`。
  - 如果有人把 `8.1.x` 放回 `dbll_v2`，以上断言会立即失败。

## 五、`dbll_v2` 的 id 变更说明（刻意变更）

- `?baseline=dbll_v2`（以及历史别名 `?baseline=dbll`）返回的供应链专项控制项 id 由 `8.1.1`–`8.1.6` **刻意改为** `SC.1`–`SC.6`；名称、描述、`related_rules`、`severity` 保持原样。
- 基线显示名由「等保 2.0」改为「供应链安全专项」，description 明确写出：id 为产品自定义，不是 GB/T 22239-2019 条款号，原 8.1.x 于 2026-12-15 改为 SC.x。
- 历史别名继续可用：`dbll` → `dbll_v2`，`financial` → `financial_2024`（`fastapi_app.py` 的 `_BASELINE_ALIASES` 原样保留），新增 `test_history_aliases_still_resolve` 钉住。
- 依赖 `dbll_v2` 旧 id 的外部调用方属于本次刻意破坏性变更，需按 `SC.x` 更新映射。

## 六、重复数据源如何移除

- 直接删除 `opensca_scanner/opensca_scanner/core/compliance/dbd_mapping.yaml`（67 行）。
- `load_mapping()` 签名不变，但不再解析 YAML：它调用 `_load_baseline_controls("dengbao_general")`，与 `check()`、`/compliance/baselines` 共用 `compliance_baselines.json` 这一份文件。
- `ComplianceChecker._load_baselines()` 也改为使用 `self.mapping_path`（默认同一份 JSON），保证 `mapping_path` 与常规加载不会指向两个来源。
- `BASELINE_REGISTRY` 从已失效的 `dbll` / `financial` 更新为四个规范 id。
- scanner 源码中已无 YAML 读取逻辑（`import yaml` 已移除）；grep `dbd_mapping` 仅剩 docstring 中的历史说明。

## 七、测试输出

全量门禁（仓库根目录 `opensca/` 下执行）：

```text
$ python -m pytest opensca_scanner/tests/ -q
...
=========== 1976 passed, 1 skipped, 1 warning in 162.07s ===========
```

- 基线为 **1969 passed / 1 skipped**；本次新增 7 个测试（`test_compliance_api.py` +6、`test_compliance.py` +1），因此为 1976 passed / 1 skipped，**0 failures**。
- 合规相关定向测试：`python -m pytest tests/test_compliance_api.py tests/test_compliance.py tests/test_docx_renderer.py tests/test_p2_integration.py -q` → **52 passed**。
- 唯一的 warning 是 `tests/test_integration.py::TestScanFlow::test_list_findings` 后台上传线程对 `MagicMock` 做 JSON 序列化的既有告警，与本次合规改动无关。

## 八、部署注意

scanner 源码是 live mount，但容器内 Python 模块已加载；**改动生效需要重启 scanner 容器**。

## 九、关注点

1. **离线部署副本未同步**：`docker/api-deploy/rootfs/app/opensca_scanner/core/compliance/checker.py` 仍是旧版（该目录也没有 JSON 基线文件）。按本次范围只改 scanner 源码与 tests，未碰部署副本；离线镜像若直接使用该副本会继续走旧逻辑，需要同步。
2. `mapping_path` 现在期望指向 `compliance_baselines.json` 格式的 JSON；若外部调用方传入自定义 YAML 路径，将得到空列表（旧 YAML 格式不再支持）。
3. 文档仍有历史引用 `dbd_mapping.yaml`（如 `docs/tech-dev-plan.md`、`docs/gap-analysis-vs-plan.md`、`docs/product-spec-v3.md` 等），本次按任务只更新了 compliance 模块 docstring，其他文档未改。
4. `web/src/test/ComplianceCenter.test.jsx` 的 mock 仍用旧 `8.1.x` + 供应链名称形状；`web/` 按范围未改。真实前端从 `/compliance/baselines` 动态取列表，第一条即 `dengbao_general`，会自动成为默认选中项。
5. `ComplianceChecker.check()` 现在对所有基线统一输出中文严重度标签（此前显式 JSON 基线的内部结果返回英文）；这让缺省内部调用（报告生成等）保持与旧 YAML 路径一致，但显式基线内部调用方若解析英文 severity 需注意。
