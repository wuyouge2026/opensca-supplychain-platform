"""Parser 单元测试。"""

import json
from pathlib import Path

import pytest

from opensca_scanner.core.models import OpenSCAResult
from opensca_scanner.cli.parser import OpenSCAResultParser as OpenSCAParser


@pytest.fixture
def parser() -> OpenSCAParser:
    """返回 OpenSCAParser 实例。"""
    return OpenSCAParser()


@pytest.fixture
def opensca_output_json() -> dict:
    """加载测试 fixtures 中的 OpenSCA 输出样例。"""
    fixtures_dir = Path(__file__).parent / "fixtures"
    json_path = fixtures_dir / "opensca_output.json"
    with open(json_path, "r", encoding="utf-8") as f:
        return json.load(f)


class TestOpenSCAParser:
    """OpenSCAParser 解析器测试。"""

    def test_parse_normal(self, parser: OpenSCAParser, sample_opensca_json: dict):
        """测试正常 JSON 的完整解析流程。"""
        result = parser.parse(sample_opensca_json)

        assert isinstance(result, OpenSCAResult)
        assert result.tool_name == "opensca-cli"
        assert result.tool_version == "v3.0.11"
        assert result.scan_time is not None

        # 应去重掉重复的 log4j-core (2.14.1)
        assert len(result.components) == 3

        # 检查组件
        names = {c.name for c in result.components}
        assert "log4j-core" in names
        assert "jackson-databind" in names
        assert "guava" in names

        # 检查漏洞（应去重掉重复的 CUSTOM-ID-0003）
        vuln_ids = {v.id for v in result.vulnerabilities}
        assert "CUSTOM-ID-0003" in vuln_ids
        assert "CUSTOM-ID-0005" in vuln_ids
        assert len(result.vulnerabilities) == 2

    def test_parse_empty_depends(self, parser: OpenSCAParser):
        """测试空 depends 数组。"""
        raw_json = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [],
        }
        result = parser.parse(raw_json)
        assert len(result.components) == 0
        assert len(result.vulnerabilities) == 0

    def test_parse_missing_depends(self, parser: OpenSCAParser):
        """测试缺少 depends 字段。"""
        raw_json = {"info": {"tool": "test", "version": "1.0", "time": ""}}
        result = parser.parse(raw_json)
        assert len(result.components) == 0
        assert len(result.vulnerabilities) == 0

    def test_parse_missing_info(self, parser: OpenSCAParser):
        """测试缺少 info 字段。"""
        raw_json = {"depends": []}
        result = parser.parse(raw_json)
        assert result.tool_name == ""
        assert result.tool_version == ""

    def test_parse_missing_fields_in_dep(self, parser: OpenSCAParser):
        """测试 depends 条目中缺失字段的容错。"""
        raw_json = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "test-component",
                    # 缺少 version, vendor 等
                }
            ],
        }
        result = parser.parse(raw_json)
        assert len(result.components) == 1
        comp = result.components[0]
        assert comp.name == "test-component"
        assert comp.version == ""  # 默认值
        assert comp.vendor == ""  # 默认值

    def test_parse_vulnerabilities_without_version_field(
        self, parser: OpenSCAParser
    ):
        """测试漏洞缺少 version 字段的容错。"""
        raw_json = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "test",
                    "version": "1.0",
                    "vulnerabilities": [
                        {
                            "id": "VULN-001",
                            "cve_id": "CVE-2024-0001",
                        }
                    ],
                }
            ],
        }
        result = parser.parse(raw_json)
        assert len(result.vulnerabilities) == 1
        vuln = result.vulnerabilities[0]
        assert vuln.id == "VULN-001"
        assert vuln.affected_version == ""  # 默认值

    def test_component_deduplication(self, parser: OpenSCAParser):
        """测试组件去重：相同 name+version 只保留一个。"""
        raw_json = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "log4j-core",
                    "vendor": "org.apache.logging.log4j",
                    "version": "2.14.1",
                    "path": ["/project/pom.xml"],
                },
                {
                    "name": "log4j-core",
                    "vendor": "org.apache.logging.log4j",
                    "version": "2.14.1",
                    "path": ["/project/lib/log4j-core.jar"],
                },
                {
                    "name": "jackson-databind",
                    "vendor": "com.fasterxml.jackson.core",
                    "version": "2.9.8",
                },
            ],
        }
        result = parser.parse(raw_json)
        assert len(result.components) == 2
        # 验证 paths 被合并（第一个组件的 paths 保留）
        log4j = [c for c in result.components if c.name == "log4j-core"][0]
        assert len(log4j.paths) == 1  # 仅保留第一个

    def test_vulnerability_deduplication(self, parser: OpenSCAParser):
        """测试漏洞去重：相同 id 只保留一个。"""
        raw_json = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "log4j-core",
                    "version": "2.14.1",
                    "vulnerabilities": [
                        {
                            "id": "CUSTOM-ID-0003",
                            "cve_id": "CVE-2021-44228",
                            "name": "Log4Shell",
                        },
                        {
                            "id": "CUSTOM-ID-0003",
                            "cve_id": "CVE-2021-44228",
                            "name": "Log4Shell",
                        },
                        {
                            "id": "CUSTOM-ID-0005",
                            "cve_id": "CVE-2021-45105",
                            "name": "DoS",
                        },
                    ],
                }
            ],
        }
        result = parser.parse(raw_json)
        assert len(result.vulnerabilities) == 2

    def test_parse_licenses_as_list_of_dicts(self, parser: OpenSCAParser):
        """测试 licenses 字段为 [{"name": "..."}] 格式。"""
        raw_json = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "test-pkg",
                    "version": "1.0",
                    "licenses": [{"name": "MIT"}],
                }
            ],
        }
        result = parser.parse(raw_json)
        assert len(result.components) == 1
        comp = result.components[0]
        assert comp.license_name == "MIT"
        assert comp.license_spdx_id == "MIT"

    def test_parse_datetime_iso(self, parser: OpenSCAParser):
        """测试 ISO 8601 时间解析。"""
        raw_json = {
            "info": {
                "tool": "test",
                "version": "1.0",
                "time": "2025-07-18T14:30:00Z",
            },
            "depends": [],
        }
        result = parser.parse(raw_json)
        assert result.scan_time is not None
        assert result.scan_time.year == 2025
        assert result.scan_time.month == 7
        assert result.scan_time.day == 18

    def test_parse_datetime_simple(self, parser: OpenSCAParser):
        """测试简单日期格式解析。"""
        raw_json = {
            "info": {
                "tool": "test",
                "version": "1.0",
                "time": "2025-07-18",
            },
            "depends": [],
        }
        result = parser.parse(raw_json)
        assert result.scan_time is not None

    def test_parse_datetime_invalid(self, parser: OpenSCAParser):
        """测试非法时间格式容错。"""
        raw_json = {
            "info": {
                "tool": "test",
                "version": "1.0",
                "time": "not-a-date",
            },
            "depends": [],
        }
        result = parser.parse(raw_json)
        assert result.scan_time is None

    def test_from_fixture_file(self, parser: OpenSCAParser, opensca_output_json: dict):
        """使用 fixtures 中的实际 JSON 文件测试解析。"""
        result = parser.parse(opensca_output_json)

        assert result.tool_name == "opensca-cli"
        assert result.tool_version == "v3.0.11"

        # log4j-core 出现两次，应去重为 1 个
        # 总组件: log4j-core, jackson-databind, guava, spring-core, express, lodash = 6
        assert len(result.components) == 6

        # 漏洞：CUSTOM-ID-0003, CUSTOM-ID-0005, CUSTOM-ID-0101
        # CUSTOM-ID-0003 出现两次应去重
        assert len(result.vulnerabilities) == 3

        # 验证 spring-core 的漏洞
        spring_vulns = [
            v
            for v in result.vulnerabilities
            if v.cve_id == "CVE-2022-22965"
        ]
        assert len(spring_vulns) == 1
