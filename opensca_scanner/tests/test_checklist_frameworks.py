"""R-16 合规框架→检查表合成器测试。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from opensca_scanner.core.checklist.frameworks import framework_checklist  # noqa: E402
from opensca_scanner.core.checklist.models import Verdict  # noqa: E402


class TestFrameworkChecklist:
    def test_shape_and_verdicts(self):
        out = framework_checklist(
            ["nist-ssdf", "eu-cra"],
            [{"rule_id": "vulnerability.cvss_9_10"}],
            {"detector_status": {"cnVuln": {"state": "ready"}}, "total_components": 3},
        )
        assert len(out["sections"]) == 2
        assert out["sections"][0].path.startswith("合规框架/")
        assert all(isinstance(i, object) for i in out["items"])
        # 全部条款都有 machine 结论（符合 或 未评估）
        assert all(r.machine_verdict is not None for r in out["responses"])
        # 部分覆盖：cnVuln ready → PW.4/PW.4.1 相关条款 符合；其余 未评估
        verdicts = {r.item_id: r.machine_verdict for r in out["responses"]}
        assert Verdict.CONFORM in verdicts.values()
        assert Verdict.NOT_ASSESSED in verdicts.values()

    def test_score_hint_ratio(self):
        out = framework_checklist(["nist-ssdf"], [], {"detector_status": {}})
        hint = out["score_hint"]
        assert hint["total"] == len(out["items"])
        assert hint["covered"] <= hint["total"]
        assert 0.0 <= hint["ratio"] <= 1.0

    def test_item_fields_checklist_native(self):
        out = framework_checklist(["eu-cra"], [], {"detector_status": {}, "total_components": 1})
        item = out["items"][0]
        assert item.section.startswith("合规框架/")
        assert item.auto_rule == "compliance_framework_mapping"
        resp = next(r for r in out["responses"] if r.item_id == item.item_id)
        assert resp.machine_rule == "compliance_framework_mapping"
        assert isinstance(resp.machine_evidence_json, list)
