"""评分计算单元测试（按文档规范重写）。"""

import pytest
from opensca_scanner.core.scoring.calculator import (
    ScoreCalculator,
    get_base_score,
    get_severity_label,
    get_severity_label_cn,
    RISK_BASE_SCORES,
)
from opensca_scanner.core.models import Component, EnhancedComponent, Finding, Vulnerability


class TestBaseScores:
    def test_known_rule_ids(self):
        """验证所有已知 rule_id 都有对应基础分"""
        known_rules = [
            "malicious.confirmed",
            "malicious.suspected",
            "vulnerability.cvss_9_10",
            "vulnerability.cvss_7_9",
            "vulnerability.cvss_4_7",
            "vulnerability.cvss_0_4",
            "source.git",
            "source.url",
            "source.local",
            "version.unpinned",
            "version.prerelease",
            "registry.unapproved",
            "license.strong_copyleft",
            "license.incompatible",
            "license.unknown",
            "component.deprecated",
        ]
        for rule_id in known_rules:
            assert get_base_score(rule_id) > 0, f"{rule_id} 应定义基础分"

    def test_unknown_returns_zero(self):
        assert get_base_score("nonexistent.001") == 0.0


class TestComponentScore:
    @pytest.fixture
    def calc(self):
        return ScoreCalculator()

    def test_no_findings(self, calc):
        assert calc.calculate_component_score([]) == 0.0

    def test_single_finding(self, calc):
        f = Finding(
            rule_id="version.unpinned",
            rule_name="版本策略检测",
            category="version_policy",
            severity="medium",
            description="test",
            component_name="test",
        )
        assert calc.calculate_component_score([f]) == 42.0

    def test_multiple_findings(self, calc):
        f1 = Finding(
            rule_id="version.unpinned",
            rule_name="版本策略检测",
            category="version_policy",
            severity="medium",
            description="",
            component_name="t",
        )
        f2 = Finding(
            rule_id="source.git",
            rule_name="来源风险检测",
            category="source_risk",
            severity="medium",
            description="",
            component_name="t",
        )
        score = calc.calculate_component_score([f1, f2])
        # highest=48, others=42, 42*0.35=14.7, total=48+14.7=62.7
        assert score == pytest.approx(62.7, 0.1)

    def test_score_capped_at_100(self, calc):
        findings = []
        for _ in range(10):
            findings.append(
                Finding(
                    rule_id="malicious.confirmed",
                    rule_name="恶意包检测",
                    category="malicious",
                    severity="critical",
                    description="",
                    component_name="t",
                )
            )
        score = calc.calculate_component_score(findings)
        assert score <= 100.0

    def test_extra_data_base_score(self, calc):
        f = Finding(
            rule_id="unknown",
            rule_name="未知规则",
            category="test",
            severity="info",
            description="",
            component_name="t",
            extra_data={"base_score": 50},
        )
        score = calc.calculate_component_score([f])
        assert score == 50.0


class TestProjectScore:
    @pytest.fixture
    def calc(self):
        return ScoreCalculator()

    def test_empty_components(self, calc):
        score, severity = calc.calculate_project_score([])
        assert score == 0.0
        assert severity == "None"

    def test_single_component(self, calc):
        comp = Component(name="test", version="1.0")
        ec = EnhancedComponent(component=comp, risk_score=42.0, risk_level="medium")
        score, severity = calc.calculate_project_score([ec])
        # term1=42*0.65=27.3, term2=42/(1*3.2)=13.125, total=40.425
        assert score == pytest.approx(40.43, 0.1)
        assert severity == "Medium"

    def test_multiple_components(self, calc):
        ecs = []
        for i in range(3):
            comp = Component(name=f"comp{i}", version="1.0")
            ec = EnhancedComponent(
                component=comp,
                risk_score=85.0 if i == 0 else 15.0,
                risk_level="critical" if i == 0 else "low",
            )
            ecs.append(ec)
        score, severity = calc.calculate_project_score(ecs)
        # term1=85*0.65=55.25
        # term2=(85+15+15)/(3*3.2)=115/9.6=11.98
        # total=55.25+11.98=67.23
        assert score == pytest.approx(67.23, 0.5)
        assert severity == "High"

    def test_score_capped_at_100(self, calc):
        comp = Component(name="test", version="1.0")
        ec = EnhancedComponent(component=comp, risk_score=95.0, risk_level="critical")
        score, severity = calc.calculate_project_score([ec])
        assert score <= 100.0


class TestSeverityMapping:
    def test_none_range(self):
        assert get_severity_label(0) == "None"
        assert get_severity_label(14) == "None"

    def test_low_range(self):
        assert get_severity_label(15) == "Low"
        assert get_severity_label(39) == "Low"

    def test_medium_range(self):
        assert get_severity_label(40) == "Medium"
        assert get_severity_label(64) == "Medium"

    def test_high_range(self):
        assert get_severity_label(65) == "High"
        assert get_severity_label(84) == "High"

    def test_critical_range(self):
        assert get_severity_label(85) == "Critical"
        assert get_severity_label(100) == "Critical"

    def test_severity_label_cn(self):
        assert get_severity_label_cn(0) == "无风险"
        assert get_severity_label_cn(20) == "低风险"
        assert get_severity_label_cn(50) == "中风险"
        assert get_severity_label_cn(75) == "高风险"
        assert get_severity_label_cn(90) == "极危"


class TestDimensionScores:
    @pytest.fixture
    def calc(self):
        return ScoreCalculator()

    def test_no_findings(self, calc):
        dims = calc.calculate_dimension_scores([])
        for d in [
            "malicious",
            "vulnerability",
            "source_risk",
            "version_policy",
            "license",
            "deprecated",
        ]:
            assert dims[d] == 0.0


class TestScoreCalculatorLoadConfig:
    def test_load_nonexistent(self):
        calc = ScoreCalculator(weights_path="/nonexistent/path.yaml")
        assert calc.calculate_component_score([]) == 0.0
