# QA 测试报告 — OpenSCA 供应链安全评估引擎

## 测试日期
2026-06-12

## 测试范围
- **T-01**：项目基础设施搭建（pyproject.toml、配置文件、数据模型、CLI入口、规则数据）
- **T-02**：OpenSCA 集成 + JSON 解析 + 国内漏洞库匹配（版本范围解析器、JSON 解析器、OpenSCA CLI 封装、规则引擎、管线编排器）

## 测试结果
- **总测试数：71**
- **通过：71**
- **失败：0**
- **测试覆盖率：3 个新测试文件 + 1 个数据文件**

## 新增测试说明

### `test_pipeline.py` — 5 个测试
- `test_init_rules_empty`：验证 Pipeline 初始化后规则列表为空
- `test_register_rule_sorts_by_priority`：验证注册后按 priority 升序排序
- `test_run_with_cn_vuln_rule_returns_findings`：使用含 CNVulnRule 的 Pipeline 运行，验证 EnhancedComponent 数量（3 个）和 Finding 不为空
- `test_run_with_cn_vuln_rule_risk_scores`：验证有漏洞组件 risk_score > 0，无漏洞组件为 0 且 risk_level 为 "safe"
- `test_run_empty_rules`：空规则列表运行不报错，且无人工发现

### `test_opensca_wrapper.py` — 4 个测试
- `test_mock_mode_returns_dict`：mock 模式返回有效 dict
- `test_mock_mode_empty_result`：无 demo 文件时返回空结果（tool: mock, depends: []）
- `test_mock_mode_with_demo_file`：传入 `db_demo.json` 时正确加载并转换数据
- `test_generate_sbom_mock`：mock 模式下 generate_sbom 返回有效 dict

### `test_models.py` — 13 个测试
- `test_default_values`：Component 默认值验证（vendor/language/paths/purl/license 默认空值）
- `test_name_version_required`：Component 必填字段验证（name + version）
- `test_full_construction`：使用 conftest fixture 测试完整构造
- `test_default_values`：Vulnerability 默认值验证
- `test_id_required`：Vulnerability id 必填字段验证
- `test_required_fields`：Finding 必填字段验证
- `test_full_construction`：Finding 完整构造
- `test_default_factory`：OpenSCAResult 空列表默认工厂
- `test_default_values`：（EnhancedComponent）验证默认字段值
- `test_default_values`：（DimensionScores）验证六维度默认全 0
- `test_minimal_construction`：Report 最小构造
- `test_json_serialization_roundtrip`：Report JSON 序列化/反序列化往返
- `test_default_values`：ScanRequest 默认值验证

### 辅助数据
- `tests/fixtures/db_demo.json`：新建的 demo 格式测试数据文件（list of dicts 格式）

## 代码审查意见

### 建议改进

1. **`opensca_scanner/core/pipeline.py:71` — 漏洞-组件关联为桩代码**
   - `_create_context` 方法中组件到漏洞的映射逻辑为 `pass`，导致 OpenSCA 原生漏洞被无条件分配给每个组件（见 `run()` 第 78-80 行 `vuln.source == "opensca"`）。
   - **建议**：实现通过漏洞元数据（如 `affected_version`、组件名）的精确映射。

2. **`opensca_scanner/cli/opensca_wrapper.py:153-176` — `_load_mock_data` 输入类型脆弱**
   - `_convert_demo_to_output` 期望输入为 `list[dict]`，但如果误传 dict 则会静默遍历字符串 key 并抛出 `AttributeError`。
   - **建议**：增加输入类型检查，对非列表输入返回空结果或清晰报错。

3. **`opensca_scanner/core/pipeline.py:196-216` — `_finding_to_vulnerability` 缺少空值保护**
   - 方法始终构造 Vulnerability 对象，但当 `vuln_data` 中缺失关键字段时，仅得到空字符串，无日志记录。
   - **建议**：对关键字段（如 `vuln_id`）做非空检查，缺失时打印 warning。

4. **`opensca_scanner/core/pipeline.py:69-71` — 多余的 `pass` 语句**
   - `component_vulns` 字典已构建但未使用，带有一个空的 `pass` 块。
   - **建议**：移除无用代码或实现其预期功能。

### 亮点
- 模型定义清晰，Pydantic 字段验证覆盖完备，JSON 序列化/反序列化工作正常。
- 管线编排器 Pipeline 的规则注册、排序、执行流程设计合理。
- OpenSCAWrapper 的 mock 模式设计便于开发和测试，无需真实 CLI 二进制。
- 版本范围解析器 VersionRange 测试覆盖了边界值、通配符、联合区间等复杂场景。

## 智能路由判定
**判定结果：** Engineer（有 Bug 需修复）

**理由：** Pipeline 中漏洞-组件关联逻辑缺失（`pass` 桩代码），导致所有 OpenSCA 原生漏洞被错误分配到每个组件的 `matched_vulnerabilities` 中。`test_run_empty_rules` 测试中 log4j-core 应有 0 条 OpenSCA 漏洞（空规则管线不应返回漏洞），但当前实际返回了 2 条。虽然这与 CNVulnRule 无关且在 T-02 范围内属于已知限制，但该行为会导致评估报告的误报。
