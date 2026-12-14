"""合规基线 HTTP 端点测试。

锁定三件事：
1. `GET /compliance/controls` 不带 baseline 时仍是旧等保 YAML 映射（历史行为不变）；
2. 三个基线 id 各自返回自己的控制项（id 前缀 8.1. / F / B）；
3. `GET /compliance/baselines` 返回三条基线元信息，未知基线 id 被 400 拒绝。
"""

import pytest
from fastapi.testclient import TestClient

import opensca_scanner.service.fastapi_app as fastapi_app
from opensca_scanner.service.fastapi_app import app

client = TestClient(app)
API = "/api"

BASELINE_IDS = ("dbll_v2", "financial_2024", "basic")

# 旧 YAML 映射（dbd_mapping.yaml）的控制项：不带 baseline 时必须原样返回
LEGACY_CONTROL_IDS = ["8.1.1", "8.1.2", "8.1.3", "8.1.4", "8.1.5", "8.1.6"]
LEGACY_FIRST_NAME = "身份鉴别"


def _controls(baseline: str | None = None) -> list[dict]:
    params = {"baseline": baseline} if baseline is not None else None
    resp = client.get(f"{API}/compliance/controls", params=params)
    assert resp.status_code == 200, resp.text
    return resp.json()


class TestComplianceControlsBaseline:
    """`/compliance/controls` 的 baseline 参数。"""

    def test_no_baseline_keeps_legacy_mapping(self):
        """缺省参数 → 旧 YAML 映射，逐项与历史一致。"""
        data = _controls()
        assert [c["id"] for c in data] == LEGACY_CONTROL_IDS
        assert data[0]["name"] == LEGACY_FIRST_NAME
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

    def test_empty_baseline_param_behaves_like_absent(self):
        """`?baseline=` 等价于不传（不能把空串当未知 id 拒绝）。"""
        assert _controls("") == _controls()

    def test_dbll_v2_returns_supply_chain_controls(self):
        data = _controls("dbll_v2")
        assert len(data) == 6
        assert all(c["id"].startswith("8.1.") for c in data)
        assert data[0]["name"] == "供应链安全策略"
        assert data[0]["severity"] == "高危"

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

    def test_unknown_baseline_rejected_with_legal_ids(self):
        resp = client.get(f"{API}/compliance/controls", params={"baseline": "no_such"})
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        for baseline_id in BASELINE_IDS:
            assert baseline_id in detail


class TestComplianceBaselinesEndpoint:
    """`/compliance/baselines` 列表端点。"""

    def test_lists_three_baselines_with_metadata(self):
        resp = client.get(f"{API}/compliance/baselines")
        assert resp.status_code == 200
        data = resp.json()
        assert [b["id"] for b in data] == list(BASELINE_IDS)
        for item in data:
            assert set(item) == {"id", "name", "description"}
            assert item["name"]
            assert item["description"]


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

    def test_check_without_baseline_uses_legacy_mapping(self):
        resp = client.get(f"{API}/compliance/check/scan-1")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_count"] == len(LEGACY_CONTROL_IDS)
        assert [c["id"] for c in data["controls"]] == LEGACY_CONTROL_IDS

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
