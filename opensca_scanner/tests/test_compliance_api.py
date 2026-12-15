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
DENGBAO_CONTROL_IDS = ["8.1.1", "8.1.2", "8.1.3", "8.1.4", "8.1.5", "8.1.6"]
DENGBAO_FIRST_NAME = "身份鉴别"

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
        """dengbao_general 保留真实 GB/T 22239-2019 条款号与评估项。"""
        data = _controls("dengbao_general")
        assert [c["id"] for c in data] == DENGBAO_CONTROL_IDS
        assert [c["name"] for c in data] == [
            "身份鉴别",
            "访问控制",
            "安全审计",
            "入侵防范",
            "数据完整性",
            "剩余信息保护",
        ]
        assert data[0]["evaluation_items"] == [
            "应采用口令、密码技术、生物技术等两种或以上组合进行身份鉴别",
            "应提供身份标识和鉴别失败处理功能",
        ]
        assert data[0]["severity"] == "高危"
        assert data[3]["severity"] == "严重"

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
        assert [c["name"] for c in data["controls"]] == [
            "身份鉴别",
            "访问控制",
            "安全审计",
            "入侵防范",
            "数据完整性",
            "剩余信息保护",
        ]
        # 缺省输出保持旧 YAML 的严重度中文标签，不能因改走 JSON 变成英文
        assert [c["severity"] for c in data["controls"]] == [
            "高危",
            "高危",
            "中危",
            "严重",
            "高危",
            "低危",
        ]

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
