"""全链路集成测试。

使用 demo 数据运行完整的端到端流程：wrapper → parser → pipeline → scoring → report。
"""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.models import Report


class TestIntegration:
    """全链路集成测试。"""

    def test_full_pipeline_with_demo_data(
        self, sample_opensca_json: dict
    ):
        """使用 demo 数据运行完整的端到端流程。"""
        engine = ScanEngine(mock=True)

        with patch(
            "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
        ) as mock_wrapper:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = sample_opensca_json
            mock_wrapper.return_value = mock_instance

            with tempfile.TemporaryDirectory() as tmpdir:
                report = engine.run(
                    project_path="/test/project",
                    output_formats=["json"],
                    output_dir=tmpdir,
                )

                # 验证 Report 结构
                assert isinstance(report, Report)
                assert report.total_components > 0
                assert report.overall_score > 0
                assert report.overall_level in (
                    "None",
                    "Low",
                    "Medium",
                    "High",
                    "Critical",
                )

                # 验证维度评分
                ds = report.dimension_scores
                assert 0 <= ds.vulnerability_density <= 100
                assert 0 <= ds.exploit_difficulty <= 100

                # 验证有组件
                assert len(report.enhanced_components) > 0

                # 验证 SBOM 条目
                assert len(report.sbom_entries) > 0
                assert "name" in report.sbom_entries[0]

    def test_risk_findings_are_generated(
        self, sample_opensca_json: dict
    ):
        """验证风险增强规则产生 Finding。"""
        engine = ScanEngine(mock=True)

        with patch(
            "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
        ) as mock_wrapper:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = sample_opensca_json
            mock_wrapper.return_value = mock_instance

            with tempfile.TemporaryDirectory() as tmpdir:
                report = engine.run(
                    project_path="/test/project",
                    output_formats=[],
                    output_dir=tmpdir,
                )

                # 验证存在 Finding（来自规则检测）
                assert len(report.all_findings) > 0

                # 验证某些组件有风险评分
                risk_scores = [
                    ec.risk_score
                    for ec in report.enhanced_components
                ]
                assert all(rs >= 0 for rs in risk_scores)

                # 验证 EnhancedComponent 的 risk_level
                risk_levels = [
                    ec.risk_level
                    for ec in report.enhanced_components
                ]
                assert all(rl in (
                    "None",
                    "Low",
                    "Medium",
                    "High",
                    "Critical",
                ) for rl in risk_levels)

    def test_report_output_files(
        self, sample_opensca_json: dict
    ):
        """验证 HTML 和 JSON 报告文件正确输出。"""
        engine = ScanEngine(mock=True)

        with patch(
            "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
        ) as mock_wrapper:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = sample_opensca_json
            mock_wrapper.return_value = mock_instance

            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)
                report = engine.run(
                    project_path="/test/project",
                    output_formats=["json", "html"],
                    output_dir=tmpdir,
                )

                # 验证文件存在
                json_files = list(tmp_path.glob("*.json"))
                html_files = list(tmp_path.glob("*.html"))

                assert len(json_files) >= 1
                assert len(html_files) >= 1

                # 验证 JSON 文件内容可解析
                for jf in json_files:
                    with open(jf, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    assert "project_name" in data
                    assert "summary" in data
                    assert data["summary"]["overall_score"] == report.overall_score

    def test_end_to_end_with_selective_rules(
        self, sample_opensca_json: dict
    ):
        """选择性启禁规则的端到端测试。"""
        engine = ScanEngine(
            mock=True,
            enable_cn_vuln=True,
            enable_malicious=False,
            enable_source_risk=False,
            enable_version_policy=False,
            enable_license_check=True,
        )

        with patch(
            "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
        ) as mock_wrapper:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = sample_opensca_json
            mock_wrapper.return_value = mock_instance

            with tempfile.TemporaryDirectory() as tmpdir:
                report = engine.run(
                    project_path="/test/project",
                    output_formats=["json"],
                    output_dir=tmpdir,
                )

                # 验证结果正常
                assert report.total_components > 0
                assert report.overall_score > 0

                # 验证只有 CNVuln 和 LicenseCheck 的规则被注册并产生 Finding
                rule_ids = {f.rule_id for f in report.all_findings}
                for rid in rule_ids:
                    assert rid in ("CN_VULN_001", "LICENSE_CHECK_001")

    def test_empty_project_scan(self):
        """空项目扫描测试。"""
        empty_data = {
            "info": {
                "tool": "opensca-cli",
                "version": "1.0.0",
                "time": "2025-01-01T00:00:00Z",
            },
            "depends": [],
        }

        engine = ScanEngine(mock=True)

        with patch(
            "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
        ) as mock_wrapper:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = empty_data
            mock_wrapper.return_value = mock_instance

            with tempfile.TemporaryDirectory() as tmpdir:
                report = engine.run(
                    project_path="/empty/project",
                    output_formats=["json"],
                    output_dir=tmpdir,
                )

                assert report.total_components == 0
                assert report.overall_score == 0.0
                assert report.overall_level == "None"
                assert report.all_findings == []
                assert report.sbom_entries == []
