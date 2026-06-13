"""数据模型单元测试。"""

from datetime import datetime

import pytest
from pydantic import ValidationError

from opensca_scanner.core.models import (
    Component,
    DimensionScores,
    EnhancedComponent,
    Finding,
    OpenSCAResult,
    Report,
    ScanRequest,
    Vulnerability,
)


class TestComponent:
    """Component 模型测试。"""

    def test_default_values(self):
        """测试 Component 默认值正确。"""
        comp = Component(name="test-pkg", version="1.0.0")
        assert comp.name == "test-pkg"
        assert comp.version == "1.0.0"
        assert comp.vendor == ""
        assert comp.language == ""
        assert comp.paths == []
        assert comp.purl == ""
        assert comp.license_name == ""
        assert comp.license_spdx_id == ""
        assert comp.raw_metadata == {}

    def test_name_version_required(self):
        """测试 name 和 version 为必填字段。"""
        with pytest.raises(ValidationError):
            Component()
        with pytest.raises(ValidationError):
            Component(name="only-name")
        with pytest.raises(ValidationError):
            Component(version="only-version")

    def test_full_construction(self, sample_component: Component):
        """测试完整构造 Component。"""
        assert sample_component.name == "log4j-core"
        assert sample_component.vendor == "org.apache.logging.log4j"
        assert sample_component.version == "2.14.1"
        assert sample_component.language == "java"
        assert sample_component.paths == ["/project/pom.xml"]


class TestVulnerability:
    """Vulnerability 模型测试。"""

    def test_default_values(self):
        """测试 Vulnerability 默认值。"""
        vuln = Vulnerability(id="VULN-001")
        assert vuln.id == "VULN-001"
        assert vuln.cve_id == ""
        assert vuln.cnnvd_id == ""
        assert vuln.cnvd_id == ""
        assert vuln.source == "opensca"

    def test_id_required(self):
        """测试 id 为必填字段。"""
        with pytest.raises(ValidationError):
            Vulnerability()


class TestFinding:
    """Finding 模型测试。"""

    def test_required_fields(self):
        """测试 Finding 必填字段验证。"""
        with pytest.raises(ValidationError):
            Finding()

    def test_full_construction(self):
        """测试完整构造 Finding。"""
        finding = Finding(
            rule_id="CN_VULN_001",
            rule_name="国内漏洞库匹配",
            category="vulnerability",
            severity="critical",
            description="发现漏洞 CVE-2021-44228",
            recommendation="升级版本",
            extra_data={"cve_id": "CVE-2021-44228"},
            component_name="log4j-core",
            component_version="2.14.1",
        )
        assert finding.rule_id == "CN_VULN_001"
        assert finding.severity == "critical"
        assert finding.extra_data["cve_id"] == "CVE-2021-44228"
        assert finding.component_name == "log4j-core"


class TestOpenSCAResult:
    """OpenSCAResult 模型测试。"""

    def test_default_factory(self):
        """测试默认工厂函数生成空列表。"""
        result = OpenSCAResult()
        assert result.components == []
        assert result.vulnerabilities == []
        assert result.raw_json == {}


class TestEnhancedComponent:
    """EnhancedComponent 模型测试。"""

    def test_default_values(self, sample_component: Component):
        """测试 EnhancedComponent 默认值。"""
        ec = EnhancedComponent(component=sample_component)
        assert ec.component == sample_component
        assert ec.matched_vulnerabilities == []
        assert ec.findings == []
        assert ec.risk_score == 0.0
        assert ec.risk_level == "unknown"


class TestDimensionScores:
    """DimensionScores 模型测试。"""

    def test_default_values(self):
        """测试 DimensionScores 默认全 0。"""
        scores = DimensionScores()
        assert scores.vulnerability_density == 0.0
        assert scores.exploit_difficulty == 0.0
        assert scores.license_risk == 0.0
        assert scores.source_risk == 0.0
        assert scores.version_policy == 0.0
        assert scores.malicious_risk == 0.0


class TestReport:
    """Report 模型测试。"""

    def test_minimal_construction(self):
        """测试最小构造 Report。"""
        now = datetime.now()
        report = Report(
            project_name="test-project",
            scan_time=now,
        )
        assert report.project_name == "test-project"
        assert report.scan_time == now
        assert report.engine_version == "1.0.0"
        assert report.total_components == 0
        assert report.overall_level == "unknown"

    def test_json_serialization_roundtrip(self):
        """测试 Report 的 JSON 序列化与反序列化。"""
        now = datetime.now()
        report = Report(
            project_name="test-project",
            scan_time=now,
            total_components=5,
            vulnerable_components=2,
            overall_score=45.0,
            overall_level="medium",
        )

        # 序列化为 JSON
        json_str = report.model_dump_json()
        assert isinstance(json_str, str)

        # 反序列化
        restored = Report.model_validate_json(json_str)
        assert restored.project_name == "test-project"
        assert restored.total_components == 5
        assert restored.vulnerable_components == 2
        assert restored.overall_score == 45.0
        assert restored.overall_level == "medium"
        assert restored.scan_time is not None


class TestScanRequest:
    """ScanRequest 模型测试。"""

    def test_default_values(self):
        """测试 ScanRequest 默认值。"""
        req = ScanRequest(project_path="/test/project")
        assert req.project_path == "/test/project"
        assert req.config_path is None
        assert req.output_formats == ["html", "json"]
        assert req.enable_cn_vuln is True
        assert req.enable_malicious_check is True
        assert req.enable_source_risk is True
        assert req.enable_version_policy is True
        assert req.enable_license_check is True
