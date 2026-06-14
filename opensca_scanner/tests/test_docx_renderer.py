"""Word 报告渲染器 + 合规基线测试。"""

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

import pytest

from opensca_scanner.core.compliance.checker import ComplianceChecker
from opensca_scanner.core.models import Report, Component, Finding, EnhancedComponent
from opensca_scanner.core.report.docx_renderer import DocxRenderer


def _make_report(project_name="test-project", score=65.0, level="medium", sev="high"):
    comp = Component(name="test-lib", version="1.0.0", license_spdx_id="MIT", license_name="MIT License")
    findings = [
        Finding(rule_id="CVE-2024-0001", rule_name="Test Vuln", category="vulnerability",
                severity=sev, description="A test vulnerability", extra_data={"source": "test"},
                component_name="test-lib", component_version="1.0.0")
    ]
    ec = EnhancedComponent(component=comp, findings=findings[:], matched_vulnerabilities=[], risk_score=50.0, risk_level="medium")
    report = Report(
        project_name=project_name, overall_score=score, overall_level=level,
        enhanced_components=[ec], scan_time=datetime.now().isoformat(), total_components=1,
    )
    report.all_findings = findings
    return report


class TestDocxRenderer:
    """Word 报告渲染器测试。"""

    def test_list_templates(self):
        """验证模板列表功能。"""
        renderer = DocxRenderer()
        templates = renderer.list_templates()
        assert len(templates) >= 3
        ids = [t["id"] for t in templates]
        assert "default" in ids
        assert "dbll" in ids
        assert "financial" in ids

    def test_resolve_template_default(self):
        renderer = DocxRenderer()
        path = renderer._resolve_template("default")
        assert path is not None
        assert path.endswith("default_template.docx")
        assert os.path.isfile(path)

    def test_resolve_template_dbll(self):
        renderer = DocxRenderer()
        path = renderer._resolve_template("dbll")
        assert path is not None
        assert path.endswith("dbll_template.docx")

    def test_resolve_template_invalid(self):
        renderer = DocxRenderer()
        path = renderer._resolve_template("nonexistent")
        assert path is None

    def test_build_context_structure(self):
        """验证上下文结构完整性。"""
        report = _make_report()
        renderer = DocxRenderer()
        context = renderer._build_context(report, "default", None)

        assert "project_info" in context
        assert "test-project" in context["project_info"]
        assert "overall_score" in context
        assert "65.0" in context["overall_score"]
        assert "risk_distribution" in context
        assert "components_table" in context
        assert "vuln_details" in context
        assert "remediation" in context

    def test_build_context_high_risk(self):
        """验证高风险项在上下文中存在。"""
        report = _make_report(sev="critical")
        renderer = DocxRenderer()
        context = renderer._build_context(report, "default", None)
        assert "A test vulnerability" in context["high_risk_items"]

    def test_render_docx(self):
        """验证 Word 文档实际生成。"""
        report = _make_report()
        renderer = DocxRenderer()
        with tempfile.TemporaryDirectory() as tmpdir:
            output = os.path.join(tmpdir, "test_report.docx")
            result = renderer.render(report, template_id="default", output_path=output)
            assert os.path.isfile(result)
            assert result.endswith(".docx")
            assert os.path.getsize(result) > 10000


class TestComplianceBaselines:
    """合规基线测试。"""

    def setup_method(self):
        self.checker = ComplianceChecker()

    def test_list_baselines(self):
        baselines = self.checker.list_baselines()
        ids = [b["id"] for b in baselines]
        assert "dbll_v2" in ids
        assert "financial_2024" in ids
        assert "basic" in ids

    def test_baseline_dbll_controls(self):
        controls = self.checker._load_baseline_controls("dbll_v2")
        assert len(controls) == 6
        assert controls[0]["id"] == "8.1.1"

    def test_baseline_financial_controls(self):
        controls = self.checker._load_baseline_controls("financial_2024")
        assert len(controls) == 8

    def test_check_baseline_match(self):
        findings = [
            Finding(rule_id="CN_VULN-001", rule_name="test", category="vuln", severity="high",
                    description="test", extra_data={"source": "cn_vuln"}, component_name="lib"),
            Finding(rule_id="LICENSE_CHECK-001", rule_name="test", category="license", severity="medium",
                    description="test", extra_data={}, component_name="lib"),
        ]
        results = self.checker.check(findings, baseline_id="dbll_v2")
        matched = [r for r in results if r["matched_rules"]]
        assert len(matched) >= 2

        c813 = next((r for r in results if r["id"] == "8.1.3"), None)
        assert c813 is not None
        assert "CN_VULN" in c813["matched_rules"]

    def test_check_financial_baseline(self):
        findings = [
            Finding(rule_id="CRYPTO-001", rule_name="test", category="crypto", severity="high",
                    description="test", extra_data={"source": "crypto"}, component_name="lib"),
        ]
        results = self.checker.check(findings, baseline_id="financial_2024")
        f7 = next((r for r in results if r["id"] == "F7"), None)
        assert f7 is not None
        assert "CRYPTO" in f7["matched_rules"]

    def test_check_no_match(self):
        findings = [
            Finding(rule_id="UNKNOWN-001", rule_name="test", category="other", severity="info",
                    description="test", extra_data={}, component_name="lib"),
        ]
        results = self.checker.check(findings, baseline_id="dbll_v2")
        uncovered = [r for r in results if r["status"] == "未覆盖"]
        assert len(uncovered) == len(results)
