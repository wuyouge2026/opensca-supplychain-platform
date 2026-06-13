"""国标 SBOM 单元测试。"""

import json
from pathlib import Path

import pytest

from opensca_scanner.core.report.sbom.gb_t_43698 import (
    GB_SBOM_FIELDS,
    map_component_to_gb,
    validate_gb_sbom,
)
from opensca_scanner.core.report.sbom.cyclonedx_ext import generate_cyclonedx_sbom
from opensca_scanner.core.models import Component, Finding, EnhancedComponent


class TestGBSBOMFields:
    def test_required_fields_count(self):
        """国标必填字段数量。"""
        assert len(GB_SBOM_FIELDS) >= 6  # 至少 6 个必填字段

    def test_field_definitions(self):
        """字段定义完整性。"""
        for field in GB_SBOM_FIELDS:
            assert "gb_field" in field
            assert "gb_key" in field
            assert "source" in field

    def test_map_component_basic(self):
        """基本组件映射。"""
        comp = Component(name="test-pkg", version="1.0.0", vendor="test-vendor")
        entry = map_component_to_gb(comp)
        assert entry["software_name"] == "test-pkg"
        assert entry["version"] == "1.0.0"
        assert entry["supplier"] == "test-vendor"

    def test_map_component_no_vendor(self):
        """无供应商组件映射。"""
        comp = Component(name="no-vendor-pkg", version="2.0.0")
        entry = map_component_to_gb(comp)
        assert entry["software_name"] == "no-vendor-pkg"
        assert entry["supplier"] == ""

    def test_map_component_with_license(self):
        """带许可证的组件映射。"""
        comp = Component(
            name="mit-pkg",
            version="1.0.0",
            license_spdx_id="MIT",
            license_name="MIT License",
        )
        entry = map_component_to_gb(comp)
        # license_spdx_id 优先
        assert entry["license"] == "MIT"

    def test_map_component_with_findings(self):
        """带有漏洞发现的组件映射。"""
        comp = Component(name="vuln-pkg", version="1.0.0")
        findings = [
            Finding(
                rule_id="CVE-2021-1234",
                rule_name="Test Vuln",
                category="vulnerability",
                severity="high",
                description="Test",
            ),
            Finding(
                rule_id="CVE-2021-5678",
                rule_name="Test Vuln 2",
                category="vulnerability",
                severity="medium",
                description="Test",
            ),
        ]
        entry = map_component_to_gb(comp, findings)
        assert "CVE-2021-1234" in entry["vuln_id"]
        assert "CVE-2021-5678" in entry["vuln_id"]


class TestGBSBOMValidation:
    def test_validate_compliant(self):
        """合规 SBOM 校验通过。"""
        entries = [{
            "software_name": "pkg",
            "version": "1.0",
            "supplier": "vendor",
            "license": "MIT",
            "purl": "pkg:generic/pkg@1.0",
            "dependency": "",
            "vuln_id": "",
            "component_type": "python",
        }]
        errors = validate_gb_sbom(entries)
        assert len(errors) == 0

    def test_validate_missing_field(self):
        """缺少字段校验失败。"""
        entries = [{"software_name": "pkg", "version": "1.0"}]
        errors = validate_gb_sbom(entries)
        assert len(errors) > 0

    def test_validate_multiple_entries(self):
        """多个条目校验。"""
        entries = [
            {
                "software_name": "pkg1",
                "version": "1.0",
                "supplier": "v1",
                "license": "MIT",
                "purl": "pkg:generic/pkg1@1.0",
                "dependency": "",
                "vuln_id": "",
                "component_type": "python",
            },
            {
                "software_name": "pkg2",
                "version": "",
                "supplier": "v2",
                "license": "",
                "purl": "",
            },
        ]
        errors = validate_gb_sbom(entries)
        assert len(errors) >= 2  # pkg2 缺少多个字段


class TestCycloneDXGeneration:
    def test_generate_basic(self):
        """基本 CycloneDX 生成。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test-project", [ec], [{"software_name": "pkg", "version": "1.0"}])
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.5"
        assert len(sbom["components"]) == 1
        assert sbom["components"][0]["name"] == "pkg"
        assert sbom["components"][0]["version"] == "1.0"

    def test_generate_multiple_components(self):
        """多组件 CycloneDX 生成。"""
        ec1 = EnhancedComponent(component=Component(name="pkg1", version="1.0"))
        ec2 = EnhancedComponent(component=Component(name="pkg2", version="2.0", vendor="v2"))
        gb1 = map_component_to_gb(ec1.component)
        gb2 = map_component_to_gb(ec2.component)

        sbom = generate_cyclonedx_sbom("multi-project", [ec1, ec2], [gb1, gb2])
        assert len(sbom["components"]) == 2
        assert sbom["components"][0]["name"] == "pkg1"
        assert sbom["components"][1]["name"] == "pkg2"
        assert sbom["components"][1]["gb_sbom"]["supplier"] == "v2"

    def test_generate_metadata(self):
        """元数据完整性。"""
        sbom = generate_cyclonedx_sbom("test", [], [])
        assert sbom["metadata"]["tools"][0]["name"] == "OpenSCA Scanner"
        assert sbom["metadata"]["component"]["name"] == "test"
        assert sbom["metadata"]["component"]["type"] == "application"
