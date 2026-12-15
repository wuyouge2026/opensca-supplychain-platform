"""合规基线 HTTP 端点测试。

锁定四件事：
1. `GET /compliance/controls` 不带 baseline 时与 `?baseline=dengbao_general` 逐字节一致；
2. 四个基线 id 各自返回自己的控制项（id 前缀 8.1. / SC / F / B），且控制项 id 全局不重复；
3. `GET /compliance/baselines` 按固定顺序返回四条基线元信息，未知基线 id 被 400 拒绝；
4. 历史别名 `dbll` / `financial` 仍解析到规范基线。
"""

import pytest
from fastapi.testclient import TestClient

import opensca_scanner.service.fastapi_app as fastapi_app
from opensca_scanner.service.fastapi_app import app

client = TestClient(app)
API = "/api"

BASELINE_IDS = ("dengbao_general", "dbll_v2", "financial_2024", "basic")

# 等保 2.0 通用要求（GB/T 22239-2019 8.1.x 条款号）的控制项
# GB/T 22239-2019 第三级 8.1 安全通用要求：10 个安全域、71 个子项（控制项 id = 8.1.x.y）
DENGBAO_CONTROL_IDS = [
    "8.1.1.1",
    "8.1.1.2",
    "8.1.1.3",
    "8.1.1.4",
    "8.1.1.5",
    "8.1.1.6",
    "8.1.1.7",
    "8.1.1.8",
    "8.1.1.9",
    "8.1.1.10",
    "8.1.2.1",
    "8.1.2.2",
    "8.1.2.3",
    "8.1.3.1",
    "8.1.3.2",
    "8.1.3.3",
    "8.1.3.4",
    "8.1.3.5",
    "8.1.3.6",
    "8.1.4.1",
    "8.1.4.2",
    "8.1.4.3",
    "8.1.4.4",
    "8.1.4.5",
    "8.1.4.6",
    "8.1.4.7",
    "8.1.4.8",
    "8.1.4.9",
    "8.1.4.10",
    "8.1.4.11",
    "8.1.5.1",
    "8.1.5.2",
    "8.1.5.3",
    "8.1.5.4",
    "8.1.6.1",
    "8.1.6.2",
    "8.1.6.3",
    "8.1.6.4",
    "8.1.7.1",
    "8.1.7.2",
    "8.1.7.3",
    "8.1.7.4",
    "8.1.7.5",
    "8.1.8.1",
    "8.1.8.2",
    "8.1.8.3",
    "8.1.8.4",
    "8.1.9.1",
    "8.1.9.2",
    "8.1.9.3",
    "8.1.9.4",
    "8.1.9.5",
    "8.1.9.6",
    "8.1.9.7",
    "8.1.9.8",
    "8.1.9.9",
    "8.1.9.10",
    "8.1.10.1",
    "8.1.10.2",
    "8.1.10.3",
    "8.1.10.4",
    "8.1.10.5",
    "8.1.10.6",
    "8.1.10.7",
    "8.1.10.8",
    "8.1.10.9",
    "8.1.10.10",
    "8.1.10.11",
    "8.1.10.12",
    "8.1.10.13",
    "8.1.10.14",
]
DENGBAO_FIRST_NAME = "安全物理环境-物理位置选择"

# 供应链安全专项（产品自定义 id，不再借用 GB 条款号）
SUPPLY_CHAIN_CONTROL_IDS = ["SC.1", "SC.2", "SC.3", "SC.4", "SC.5", "SC.6"]


def _controls(baseline: str | None = None) -> list[dict]:
    params = {"baseline": baseline} if baseline is not None else None
    resp = client.get(f"{API}/compliance/controls", params=params)
    assert resp.status_code == 200, resp.text
    return resp.json()


class TestComplianceControlsBaseline:
    """`/compliance/controls` 的 baseline 参数。"""

    def test_no_baseline_returns_dengbao_general_controls(self):
        """缺省参数 → 等保 2.0 通用要求控制项，与历史 YAML 内容一致。"""
        data = _controls()
        assert [c["id"] for c in data] == DENGBAO_CONTROL_IDS
        assert data[0]["name"] == DENGBAO_FIRST_NAME
        # 响应模型未变：字段集合固定
        assert set(data[0]) == {
            "id",
            "name",
            "description",
            "evaluation_items",
            "matched_rules",
            "status",
            "severity",
        }
        assert all(c["status"] == "未覆盖" for c in data)

    def test_no_baseline_bytes_equal_dengbao_general(self):
        """缺省参数与显式 dengbao_general 的响应逐字节一致（消除同 id 异义）。"""
        default_resp = client.get(f"{API}/compliance/controls")
        explicit_resp = client.get(
            f"{API}/compliance/controls", params={"baseline": "dengbao_general"}
        )
        assert default_resp.status_code == 200, default_resp.text
        assert explicit_resp.status_code == 200, explicit_resp.text
        assert default_resp.content == explicit_resp.content

    def test_empty_baseline_param_behaves_like_absent(self):
        """`?baseline=` 等价于不传（不能把空串当未知 id 拒绝）。"""
        assert _controls("") == _controls()

    def test_dengbao_general_keeps_gbt_clause_content(self):
        """dengbao_general 是完整的 GB/T 22239-2019 第三级 8.1 安全通用要求（71 项）。"""
        data = _controls("dengbao_general")
        assert len(data) == 71
        assert [c["id"] for c in data] == DENGBAO_CONTROL_IDS
        by_id = {c["id"]: c for c in data}
        # 典型条款：8.1.4.1 身份鉴别（原 6 条之一，改到真实条款号）
        assert by_id["8.1.4.1"]["name"] == "安全计算环境-身份鉴别"
        assert by_id["8.1.4.4"]["name"] == "安全计算环境-入侵防范"
        assert by_id["8.1.4.10"]["name"] == "安全计算环境-剩余信息保护"
        assert by_id["8.1.4.1"]["evaluation_items"][0].startswith("应对登录的用户进行身份标识和鉴别")
        assert any("应采用口令、密码技术" in it for it in by_id["8.1.4.1"]["evaluation_items"])
        assert by_id["8.1.4.4"]["severity"] == "严重"
        assert by_id["8.1.4.10"]["severity"] == "低危"
        # 211 条测评项（a/b/c…）全部收入
        assert sum(len(c["evaluation_items"]) for c in data) == 211
        # 10 个域都有控制项
        domains = {c["id"].rsplit(".", 1)[0] for c in data}
        assert len(domains) == 10

    def test_dbll_v2_returns_supply_chain_controls_with_product_ids(self):
        """dbll_v2 是产品自定义供应链专项，id 为 SC.x 而非 GB 条款号。"""
        data = _controls("dbll_v2")
        assert len(data) == 6
        assert [c["id"] for c in data] == SUPPLY_CHAIN_CONTROL_IDS
        assert all(c["id"].startswith("SC.") for c in data)
        assert data[0]["name"] == "供应链安全策略"
        assert data[0]["severity"] == "高危"

    def test_dengbao_general_and_dbll_v2_ids_disjoint(self):
        """回归：两个标准绝不能共用控制项 id。"""
        dengbao_ids = {c["id"] for c in _controls("dengbao_general")}
        supply_ids = {c["id"] for c in _controls("dbll_v2")}
        assert dengbao_ids == set(DENGBAO_CONTROL_IDS)
        assert supply_ids == set(SUPPLY_CHAIN_CONTROL_IDS)
        assert dengbao_ids.isdisjoint(supply_ids)

    def test_control_ids_unique_across_all_baselines(self):
        """回归：全部基线控制项 id 并集无重复。"""
        all_ids = [c["id"] for baseline in BASELINE_IDS for c in _controls(baseline)]
        assert len(all_ids) == len(set(all_ids))

    def test_financial_2024_returns_f_controls(self):
        data = _controls("financial_2024")
        assert len(data) == 8
        assert all(c["id"].startswith("F") for c in data)
        assert data[0]["id"] == "F1"

    def test_basic_returns_b_controls(self):
        data = _controls("basic")
        assert len(data) == 5
        assert all(c["id"].startswith("B") for c in data)
        assert data[0]["id"] == "B1"

    def test_history_aliases_still_resolve(self):
        """历史别名 dbll / financial 继续解析到规范基线。"""
        assert _controls("dbll") == _controls("dbll_v2")
        assert _controls("financial") == _controls("financial_2024")

    def test_unknown_baseline_rejected_with_legal_ids(self):
        resp = client.get(f"{API}/compliance/controls", params={"baseline": "no_such"})
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        for baseline_id in BASELINE_IDS:
            assert baseline_id in detail


class TestComplianceBaselinesEndpoint:
    """`/compliance/baselines` 列表端点。"""

    def test_lists_four_baselines_with_metadata(self):
        resp = client.get(f"{API}/compliance/baselines")
        assert resp.status_code == 200
        data = resp.json()
        assert [b["id"] for b in data] == list(BASELINE_IDS)
        for item in data:
            assert set(item) == {"id", "name", "description"}
            assert item["name"]
            assert item["description"]
        descriptions = {b["id"]: b["description"] for b in data}
        assert "GB/T 22239" in descriptions["dengbao_general"]
        assert "SC." in descriptions["dbll_v2"]


class _FakeStorage:
    """最小存储桩：只服务合规检查端点需要的 get / list_findings。"""

    def get(self, scan_id: str):
        if scan_id == "scan-1":
            return {"status": "completed", "project_name": "demo"}
        return None

    def list_findings(self):
        return []


class TestComplianceCheckBaseline:
    """`/compliance/check/{scan_id}` 的 baseline 透传（语义不变，只换控制项集合）。"""

    @pytest.fixture(autouse=True)
    def _fake_storage(self, monkeypatch):
        monkeypatch.setattr(fastapi_app, "_storage", _FakeStorage())

    def test_check_without_baseline_uses_dengbao_general(self):
        resp = client.get(f"{API}/compliance/check/scan-1")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_count"] == len(DENGBAO_CONTROL_IDS)
        assert [c["id"] for c in data["controls"]] == DENGBAO_CONTROL_IDS
        by_id = {c["id"]: c for c in data["controls"]}
        assert by_id["8.1.4.4"]["name"] == "安全计算环境-入侵防范"
        # 缺省输出保持中文严重度标签，不能因改走 JSON 变成英文
        assert by_id["8.1.4.1"]["severity"] == "高危"
        assert by_id["8.1.4.4"]["severity"] == "严重"
        assert by_id["8.1.4.10"]["severity"] == "低危"

    def test_check_without_baseline_bytes_equal_dengbao_general(self):
        default_resp = client.get(f"{API}/compliance/check/scan-1")
        explicit_resp = client.get(
            f"{API}/compliance/check/scan-1",
            params={"baseline": "dengbao_general"},
        )
        assert default_resp.status_code == 200, default_resp.text
        assert explicit_resp.status_code == 200, explicit_resp.text
        assert default_resp.content == explicit_resp.content

    def test_check_threads_baseline(self):
        resp = client.get(
            f"{API}/compliance/check/scan-1", params={"baseline": "financial_2024"}
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_count"] == 8
        assert all(c["id"].startswith("F") for c in data["controls"])

    def test_check_rejects_unknown_baseline(self):
        resp = client.get(
            f"{API}/compliance/check/scan-1", params={"baseline": "no_such"}
        )
        assert resp.status_code == 400
        assert "dbll_v2" in resp.json()["detail"]


# `POST /compliance/check-findings` 的 findings 条数上限（与实现保持一致）。
_COMPLIANCE_FINDINGS_CAP = 10_000

# 扫描器持久化的原始 Finding 形状（JSONRenderer 产出；Spring raw_json 即此形状）：
# 只有 severity，没有 severity_raw，extra_data.source 承载引擎来源。
_RAW_FINDING = {
    "schemaVersion": 1,
    "rule_id": "MALICIOUS_001",
    "rule_name": "恶意组件",
    "category": "malicious",
    "severity": "high",
    "description": "命中恶意组件规则",
    "recommendation": "移除该组件",
    "extra_data": {"source": "malicious"},
    "component_name": "pkg-bad",
    "component_version": "1.0.0",
    "status": "open",
}


def _post_check_findings(
    findings: list[dict],
    *,
    baseline: str | None = None,
    project_name: str = "demo",
    scan_id: str = "scan-1",
):
    body = {
        "findings": findings,
        "project_name": project_name,
        "scan_id": scan_id,
    }
    if baseline is not None:
        body["baseline"] = baseline
    return client.post(f"{API}/compliance/check-findings", json=body)


class TestComplianceCheckFindings:
    """`POST /compliance/check-findings`：不依赖扫描服务内存结果库的合规判定。"""

    def test_post_matches_get_for_same_findings(self, monkeypatch):
        """同一批 findings，POST 与 GET 的响应形状与内容一致。"""
        stored_finding = {
            "id": "scan-1:1",
            "scan_id": "scan-1",
            "cveId": "MALICIOUS_001",
            "title": "命中恶意组件规则",
            "severity": "高危",
            "severity_raw": "high",
            "component": "pkg-bad",
            "component_version": "1.0.0",
            "status": "待确认",
            "type": "恶意组件",
            "category": "malicious",
            "rule_id": "MALICIOUS_001",
            "rule_name": "恶意组件",
            "extra_data": {"source": "malicious"},
        }

        class _StorageWithFindings(_FakeStorage):
            def list_findings(self):
                return [stored_finding]

        monkeypatch.setattr(fastapi_app, "_storage", _StorageWithFindings())
        get_resp = client.get(f"{API}/compliance/check/scan-1")
        post_resp = _post_check_findings([stored_finding])
        assert get_resp.status_code == 200, get_resp.text
        assert post_resp.status_code == 200, post_resp.text
        assert post_resp.json() == get_resp.json()
        assert set(post_resp.json()) == {
            "project_name",
            "scan_id",
            "controls",
            "compliant_count",
            "partial_count",
            "non_compliant_count",
            "uncovered_count",
            "total_count",
            "overall_status",
        }

    def test_post_accepts_persisted_raw_json_shape(self):
        """raw_json 形状（severity 英文、无 severity_raw）也能驱动高/严重判定。"""
        resp = _post_check_findings([_RAW_FINDING])
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["non_compliant_count"] > 0
        assert data["overall_status"] == "不符合"
        by_id = {c["id"]: c for c in data["controls"]}
        assert by_id["8.1.4.4"]["status"] == "不符合"
        assert data["project_name"] == "demo"
        assert data["scan_id"] == "scan-1"

    def test_post_resolves_history_baseline_aliases(self):
        """dbll/financial 别名与规范 id 等价。"""
        for alias, canonical in (("dbll", "dbll_v2"), ("financial", "financial_2024")):
            alias_resp = _post_check_findings([], baseline=alias)
            canonical_resp = _post_check_findings([], baseline=canonical)
            assert alias_resp.status_code == 200, alias_resp.text
            assert alias_resp.json() == canonical_resp.json()
        assert [c["id"] for c in _post_check_findings([], baseline="dbll").json()["controls"]] == [
            "SC.1",
            "SC.2",
            "SC.3",
            "SC.4",
            "SC.5",
            "SC.6",
        ]

    def test_post_rejects_unknown_baseline(self):
        resp = _post_check_findings([], baseline="no_such")
        assert resp.status_code == 400
        assert "dbll_v2" in resp.json()["detail"]

    def test_post_empty_findings_all_uncovered(self):
        """空 findings 合法：控制项全部未覆盖。"""
        resp = _post_check_findings([])
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["total_count"] == len(DENGBAO_CONTROL_IDS)
        assert all(c["status"] == "未覆盖" for c in data["controls"])
        assert data["uncovered_count"] == data["total_count"]
        assert data["compliant_count"] == 0
        assert data["partial_count"] == 0
        assert data["non_compliant_count"] == 0
        assert data["overall_status"] == "未覆盖"

    def test_post_oversized_findings_rejected_with_readable_400(self):
        resp = _post_check_findings(
            [{} for _ in range(_COMPLIANCE_FINDINGS_CAP + 1)]
        )
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        assert "上限" in detail
        assert str(_COMPLIANCE_FINDINGS_CAP) in detail
