"""测试 RiskSummarizer 模块。"""

import json
import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from opensca_scanner.core.nlp.summarizer import RiskSummarizer


# 模拟的 Finding 对象
class MockFinding:
    def __init__(self, category="vulnerability", severity="high", component_name="lodash",
                 description="原型链污染漏洞", recommendation="升级到 4.18.0 以上版本",
                 rule_id="CVE-2024-001", extra_data=None):
        self.category = category
        self.severity = severity
        self.component_name = component_name
        self.component_version = "4.17.20"
        self.description = description
        self.recommendation = recommendation
        self.rule_id = rule_id
        self.extra_data = extra_data if extra_data is not None else {"base_score": 75.0, "source": ""}


class MockReport:
    def __init__(self, findings=None):
        self.all_findings = findings if findings is not None else [MockFinding()]
        self.total_components = 10
        self.overall_score = 45.0


@pytest.fixture
def summarizer():
    return RiskSummarizer()


@pytest.fixture
def mock_finding():
    return MockFinding()


class TestRiskSummarizer:
    """测试 RiskSummarizer 基本功能。"""

    def test_init_defaults(self, summarizer):
        assert summarizer.model_path == ""
        assert summarizer._model is None
        assert summarizer.is_model_ready() is False

    def test_template_summarize_vulnerability(self, summarizer, mock_finding):
        summary = summarizer._template_summarize(mock_finding)
        assert "lodash" in summary
        assert "高危" in summary
        assert "原型链" in summary

    def test_template_summarize_malicious(self, summarizer):
        finding = MockFinding(category="malicious", severity="critical",
                              component_name="evil-pkg", description="数据外传")
        summary = summarizer._template_summarize(finding)
        assert "恶意包" in summary
        assert "evil-pkg" in summary
        assert "严重" in summary

    def test_template_summarize_license(self, summarizer):
        finding = MockFinding(category="license", severity="medium",
                              component_name="gpl-lib",
                              description="GPL-3.0 许可证不兼容")
        summary = summarizer._template_summarize(finding)
        assert "许可证" in summary
        assert "gpl-lib" in summary

    def test_template_summarize_code_quality(self, summarizer):
        finding = MockFinding(category="code_quality", severity="low",
                              component_name="old-utils",
                              description="使用了已废弃 API")
        summary = summarizer._template_summarize(finding)
        assert "代码质量" in summary
        assert "old-utils" in summary

    def test_summarize_with_model_not_ready(self, summarizer, mock_finding):
        # 当模型不可用时，应该回退到模板
        summary = summarizer.summarize(mock_finding)
        assert "lodash" in summary

    def test_summarize_batch(self, summarizer):
        findings = [
            MockFinding(category="vulnerability", component_name="pkg1", description="漏洞1"),
            MockFinding(category="malicious", component_name="pkg2", description="恶意2"),
            MockFinding(category="license", component_name="pkg3", description="许可证问题"),
        ]
        summaries = summarizer.summarize_batch(findings)
        assert len(summaries) == 3
        assert "pkg1" in summaries[0]
        assert "pkg2" in summaries[1]
        assert "pkg3" in summaries[2]

    @patch.object(RiskSummarizer, "is_model_ready", return_value=True)
    def test_model_summarize(self, mock_ready, summarizer, mock_finding):
        """测试模型摘要路径。"""
        mock_tokenizer = MagicMock()
        mock_tokenizer.decode.return_value = "模拟摘要：存在高危漏洞"
        mock_model = MagicMock()
        mock_model.generate.return_value = [MagicMock()]

        # 手动注入 mock 对象
        summarizer._model = mock_model
        summarizer._tokenizer = mock_tokenizer

        summary = summarizer._model_summarize(mock_finding)
        assert summary == "模拟摘要：存在高危漏洞"

    def test_model_not_ready_without_path(self, summarizer):
        assert summarizer.is_model_ready() is False

    def test_model_ready_with_path(self):
        """当模型路径包含 config.json 时应返回 True。"""
        tmp_dir = tempfile.mkdtemp()
        try:
            model_dir = os.path.join(tmp_dir, "models", "summarizer")
            os.makedirs(model_dir)
            config_file = os.path.join(model_dir, "config.json")
            with open(config_file, "w") as f:
                f.write("{}")
            summarizer = RiskSummarizer(model_dir)
            assert summarizer.is_model_ready()
        finally:
            import shutil
            shutil.rmtree(tmp_dir, ignore_errors=True)


class TestExecutiveSummary:
    """测试执行摘要功能（Task 2.4）。"""

    @pytest.fixture
    def report(self):
        findings = [
            MockFinding(category="vulnerability", severity="critical",
                        component_name="express", description="远程代码执行漏洞",
                        recommendation="升级到 4.18.0", rule_id="CVE-2024-001"),
            MockFinding(category="malicious", severity="high",
                        component_name="evil-pkg", description="已知恶意包",
                        recommendation="立即移除", rule_id="MAL-001"),
            MockFinding(category="license", severity="medium",
                        component_name="gpl-lib", description="GPL 许可证不兼容",
                        recommendation="更换许可证兼容的库", rule_id="LIC-001"),
        ]
        return MockReport(findings=findings)

    def test_template_executive_summary(self, summarizer, report):
        result = summarizer.generate_executive_summary(report, top_n=3)
        assert "summary" in result
        assert "top_risks" in result
        assert "recommendations" in result
        assert result["summary"]
        assert "10" in result["summary"]
        assert "3" in result["summary"]

    def test_top_risks_count(self, summarizer, report):
        result = summarizer.generate_executive_summary(report, top_n=2)
        assert len(result["top_risks"]) == 2

    def test_top_risks_content(self, summarizer, report):
        result = summarizer.generate_executive_summary(report, top_n=3)
        assert result["top_risks"][0]["component"] == "express@4.17.20"
        assert result["top_risks"][0]["severity"] == "critical"

    def test_recommendations(self, summarizer, report):
        result = summarizer.generate_executive_summary(report, top_n=3)
        assert len(result["recommendations"]) > 0
        assert result["recommendations"][0]["suggestion"] is not None

    def test_priority_p0_for_high_score(self, summarizer):
        finding = MockFinding(extra_data={"base_score": 90, "source": ""})
        report = MockReport(findings=[finding])
        result = summarizer.generate_executive_summary(report, top_n=1)
        assert result["recommendations"][0]["priority"] == "P0"

    def test_reachable_scoring(self, summarizer):
        finding = MockFinding(
            extra_data={"base_score": 70, "source": "depreach", "reachability": {"f1": {"is_reachable": True}}}
        )
        report = MockReport(findings=[finding])
        result = summarizer.generate_executive_summary(report, top_n=1)
        # 可达漏洞加权 1.2 倍: 70 * 1.2 = 84
        assert result["top_risks"][0]["score"] == pytest.approx(84.0)

    def test_empty_findings(self, summarizer):
        report = MockReport(findings=[])
        result = summarizer.generate_executive_summary(report, top_n=3)
        assert result["summary"]
        assert len(result["top_risks"]) == 0
        assert len(result["recommendations"]) == 0
