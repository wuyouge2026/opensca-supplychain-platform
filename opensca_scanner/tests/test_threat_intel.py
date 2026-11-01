"""G-04 威胁情报优先级（KEV/EPSS）单元测试。"""

from pathlib import Path

import pytest

from opensca_scanner.core.models import Finding
from opensca_scanner.core.scoring.calculator import ScoreCalculator
from opensca_scanner.core.scoring.threat_intel import ThreatIntel


@pytest.fixture
def libpack(tmp_path: Path) -> Path:
    """构造一个含 KEV/EPSS 数据的最小 libpack。"""
    platform = tmp_path / "platform"
    platform.mkdir(parents=True)
    (platform / "kev.json").write_text(
        '{"dateReleased":"2026-10-01","count":2,"cves":['
        '{"cve":"CVE-2021-44228","vendor":"Apache","product":"Log4j","dateAdded":"2021-12-10","knownRansomware":false},'
        '{"cve":"CVE-2024-99999","vendor":"X","product":"Y","dateAdded":"2024-01-01","knownRansomware":true}]}',
        encoding="utf-8",
    )
    (platform / "epss-top.json").write_text(
        '{"generated":"","count":3,"scores":['
        '{"cve":"CVE-2021-44228","epss":0.97,"percentile":0.99},'
        '{"cve":"CVE-2023-22222","epss":0.20,"percentile":0.80},'
        '{"cve":"CVE-2023-33333","epss":0.03,"percentile":0.50}]}',
        encoding="utf-8",
    )
    return tmp_path


class TestThreatIntelLoad:
    def test_load_missing_libpack_NoOp(self):
        intel = ThreatIntel("")
        assert not intel.is_kev("CVE-2021-44228")
        assert intel.epss("CVE-2021-44228") is None

    def test_kev_membership(self, libpack):
        intel = ThreatIntel(str(libpack))
        assert intel.is_kev("CVE-2021-44228")
        assert intel.is_kev(" cve-2024-99999 ")  # 大小写/空白容忍
        assert not intel.is_kev("CVE-2099-00001")

    def test_epss_lookup(self, libpack):
        intel = ThreatIntel(str(libpack))
        pair = intel.epss("CVE-2021-44228")
        assert pair is not None and pair[0] == pytest.approx(0.97)
        assert intel.epss("CVE-2099-00001") is None


class TestPriorityApply:
    def test_kev_raises_to_92(self, libpack):
        intel = ThreatIntel(str(libpack))
        score, tags = intel.apply_priority(50.0, "CVE-2021-44228")
        # KEV 下限 92，EPSS(0.97) 再 +10 → 封顶 100
        assert score == 100.0
        assert tags["kev"] is True and tags["epss_boost"] == 10.0
        # 无 EPSS 数据的 KEV：恰为下限 92
        assert intel.apply_priority(50.0, "CVE-2024-99999")[0] == 92.0

    def test_epss_tiers(self, libpack):
        intel = ThreatIntel(str(libpack))
        assert intel.apply_priority(50.0, "CVE-2023-22222")[0] == pytest.approx(55.0)  # +5
        assert intel.apply_priority(50.0, "CVE-2023-33333")[0] == pytest.approx(52.0)  # +2
        assert intel.apply_priority(50.0, "CVE-2099-00001")[0] == 50.0  # 无数据不加分

    def test_cap_at_100(self, libpack):
        intel = ThreatIntel(str(libpack))
        score, _ = intel.apply_priority(95.0, "CVE-2023-22222")
        assert score == 100.0

    def test_extract_cve_aliases(self):
        assert ThreatIntel.extract_cve({"cve_id": "CVE-2020-9488"}) == "CVE-2020-9488"
        assert ThreatIntel.extract_cve({"vulnerability_id": "cve-2020-9488"}) == "CVE-2020-9488"
        assert ThreatIntel.extract_cve({"foo": "bar"}) == ""

    def test_extract_cve_from_rule_id(self):
        """实测：OSV/Trivy 引擎发现把 CVE 写在 rule_id —— 必须回退取到。"""
        assert ThreatIntel.extract_cve({}, "CVE-2021-44228") == "CVE-2021-44228"
        assert ThreatIntel.extract_cve({}, "SOURCE_RISK_001") == ""


class TestCalculatorIntegration:
    def _vuln_finding(self, cve: str) -> Finding:
        return Finding(
            rule_id="vulnerability.cvss_4_7",
            rule_name="漏洞",
            category="vulnerability",
            severity="medium",
            description="test",
            component_name="pkg",
            component_version="1.0",
            extra_data={"source": "trivy", "cve_id": cve, "base_score": 50.0},
        )

    def test_kev_finding_boosted_and_tagged(self, libpack):
        calc = ScoreCalculator(threat_intel=ThreatIntel(str(libpack)))
        f = self._vuln_finding("CVE-2021-44228")
        score = calc._get_finding_score(f)
        assert score >= 92.0
        assert f.extra_data.get("kev") is True

    def test_plain_finding_untouched(self, libpack):
        calc = ScoreCalculator(threat_intel=ThreatIntel(str(libpack)))
        f = self._vuln_finding("CVE-2099-00001")
        base = f.extra_data["base_score"]
        assert calc._get_finding_score(f) <= base * 1.0  # 无 KEV/EPSS 仅受可达性因子影响
        assert "kev" not in f.extra_data
