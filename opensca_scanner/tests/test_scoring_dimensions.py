"""评分维度与权重测试（对应问题清单第 6 项）。

历史缺陷：
1. ``exploit_difficulty`` 在模型里存在，但引擎侧恒填 0——雷达图上那条维度是假的；
2. 文档说"六维加权"，代码里既没有权重表，维度分也只是等权平均；
3. 综合分/组件分的 0.65、3.2、0.35 三个"权重"硬编码在函数里，改口径必须改代码。

修复后锁住：维度分有 7 个且利用优先级真的会变；综合分/组件分系数来自配置，
并且配置写坏（分母 ≤ 0）时不会炸掉分数。
"""

import pytest

from opensca_scanner.core.models import EnhancedComponent, Finding
from opensca_scanner.core.scoring.calculator import ScoreCalculator, get_severity_label


def _vuln(severity="high", **extra) -> Finding:
    return Finding(
        rule_id="CVE-2021-44228",
        rule_name="log4j",
        category="vulnerability",
        severity=severity,
        description="remote code execution",
        extra_data=dict(extra),
    )


def _calc(monkeypatch, weights_path=""):
    # 测试不依赖 libpack 情报库
    return ScoreCalculator(weights_path=weights_path)


class TestExploitDimension:
    def test_dimension_dict_has_seven_keys(self):
        dims = _calc(None).calculate_dimension_scores([])
        assert set(dims) == {
            "malicious",
            "vulnerability",
            "source_risk",
            "version_policy",
            "license",
            "deprecated",
            "exploit",
        }

    def test_known_exploited_scores_highest(self):
        dims = _calc(None).calculate_dimension_scores([_vuln(known_exploited=True)])
        assert dims["exploit"] == 95.0

    @pytest.mark.parametrize(
        "epss,expected",
        [(0.9, 85.0), (0.5, 85.0), (0.2, 65.0), (0.1, 65.0), (0.01, 50.0), (0.0, 30.0)],
    )
    def test_epss_bands(self, epss, expected):
        dims = _calc(None).calculate_dimension_scores([_vuln(epss_score=epss)])
        assert dims["exploit"] == expected

    @pytest.mark.parametrize(
        "severity,expected",
        [("critical", 80.0), ("high", 65.0), ("medium", 45.0), ("low", 25.0)],
    )
    def test_severity_fallback_when_no_intel(self, severity, expected):
        dims = _calc(None).calculate_dimension_scores([_vuln(severity=severity)])
        assert dims["exploit"] == expected

    def test_exploit_is_zero_without_vulnerabilities(self):
        dims = _calc(None).calculate_dimension_scores([])
        assert dims["exploit"] == 0.0

    def test_kev_beats_epss(self):
        dims = _calc(None).calculate_dimension_scores(
            [_vuln(known_exploited=True, epss_score=0.99)]
        )
        assert dims["exploit"] == 95.0


class TestConfigurableWeights:
    def _write_weights(self, tmp_path, text: str) -> str:
        path = tmp_path / "weights.yaml"
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_project_score_uses_configured_max_weight(self, tmp_path):
        """把最大组件权重设成 1.0、摊薄分母设成极大 → 分数应等于最大组件分。"""
        path = self._write_weights(
            tmp_path,
            "project_score:\n  max_component_weight: 1.0\n  mean_share_divisor: 1000\n",
        )
        calc = ScoreCalculator(weights_path=path)
        comps = [
            EnhancedComponent(component={"name": "a", "version": "1"}, risk_score=40.0),
            EnhancedComponent(component={"name": "b", "version": "1"}, risk_score=20.0),
        ]
        score, _ = calc.calculate_project_score(comps)
        # term1 = 40×1.0；term2 = 60/(2×1000) = 0.03（摊薄项非零，用极小容差断言）
        assert score == pytest.approx(40.03, abs=0.01)

    def test_project_score_defaults_when_not_configured(self):
        calc = ScoreCalculator()
        comps = [
            EnhancedComponent(component={"name": "a", "version": "1"}, risk_score=40.0),
            EnhancedComponent(component={"name": "b", "version": "1"}, risk_score=20.0),
        ]
        score, label = calc.calculate_project_score(comps)
        # 40*0.65 + 60/(2*3.2) = 26 + 9.375 = 35.375
        assert score == pytest.approx(35.38, abs=0.01)
        assert label == get_severity_label(score)

    def test_component_score_uses_configured_marginal_weight(self, tmp_path):
        path = self._write_weights(
            tmp_path, "component_score:\n  other_findings_weight: 0.0\n"
        )
        calc = ScoreCalculator(weights_path=path)
        findings = [_vuln("critical"), _vuln("low")]
        # 边际权重 0 → 组件分 = 最高发现分
        assert calc.calculate_component_score(findings) == pytest.approx(85.0, abs=0.01)

    def test_zero_divisor_falls_back_instead_of_crashing(self, tmp_path):
        path = self._write_weights(
            tmp_path,
            "project_score:\n  max_component_weight: 0.65\n  mean_share_divisor: 0\n",
        )
        calc = ScoreCalculator(weights_path=path)
        comps = [
            EnhancedComponent(component={"name": "a", "version": "1"}, risk_score=40.0)
        ]
        score, _ = calc.calculate_project_score(comps)
        assert isinstance(score, float) and score > 0

    def test_broken_yaml_does_not_crash(self, tmp_path):
        path = self._write_weights(tmp_path, "project_score: [not-a-dict")
        calc = ScoreCalculator(weights_path=path)
        assert calc.project_weights["max_component_weight"] == 0.65

    def test_dimension_weights_loaded(self, tmp_path):
        path = self._write_weights(tmp_path, "dimension_weights:\n  vulnerability: 0.9\n")
        calc = ScoreCalculator(weights_path=path)
        assert calc.dimension_weights["vulnerability"] == 0.9
        # 未覆盖的维度保留默认值
        assert calc.dimension_weights["malicious"] == 0.25
