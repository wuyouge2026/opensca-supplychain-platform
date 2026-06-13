"""自定义规则单元测试。"""

import json
import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest
import yaml

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.custom_rule import (
    CustomRule,
    CustomRuleLoader,
    CustomRuleConfig,
    CustomRulesFile,
)
from opensca_scanner.core.pipeline import Pipeline


class TestCustomRule:
    """测试 CustomRule 核心逻辑。"""

    def test_exact_match_component_name(self):
        """精确匹配组件名。"""
        rule = CustomRule(
            rule_id="TEST-001",
            rule_name="Block lodash",
            severity="medium",
            priority=35,
            description="禁止使用 lodash",
            recommendation="改用原生方法",
            match_type="component_name",
            match_pattern="lodash",
            match_mode="exact",
        )
        comp = Component(name="lodash", version="4.17.21")
        findings = rule.analyze(comp, {})
        assert len(findings) == 1
        assert findings[0].rule_id == "TEST-001"
        assert findings[0].component_name == "lodash"

    def test_exact_match_no_false_positive(self):
        """精确匹配不应误报。"""
        rule = CustomRule(
            rule_id="TEST-001",
            rule_name="Block lodash",
            severity="medium",
            priority=35,
            description="禁止使用 lodash",
            recommendation="改用原生方法",
            match_type="component_name",
            match_pattern="lodash",
            match_mode="exact",
        )
        comp = Component(name="lodash-es", version="1.0.0")
        findings = rule.analyze(comp, {})
        assert len(findings) == 0  # "lodash" != "lodash-es"

    def test_contains_match(self):
        """包含匹配。"""
        rule = CustomRule(
            rule_id="TEST-002",
            rule_name="Block GPL",
            severity="high",
            priority=35,
            description="禁止 GPL 许可证",
            recommendation="替换许可证",
            match_type="license",
            match_pattern="GPL",
            match_mode="contains",
        )
        comp = Component(
            name="some-lib",
            version="1.0",
            license_name="GPL-3.0-only",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1
        assert findings[0].rule_id == "TEST-002"

    def test_regex_match(self):
        """正则匹配。"""
        rule = CustomRule(
            rule_id="TEST-003",
            rule_name="Suspect vendor",
            severity="low",
            priority=35,
            description="可疑厂商",
            recommendation="核实",
            match_type="vendor",
            match_pattern=r"unknown\..*corp",
            match_mode="regex",
        )
        comp = Component(
            name="lib-x",
            version="1.0",
            vendor="unknown.suspicious.corp",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1

    def test_regex_no_match(self):
        """正则不匹配。"""
        rule = CustomRule(
            rule_id="TEST-003",
            rule_name="Suspect vendor",
            severity="low",
            priority=35,
            description="可疑厂商",
            recommendation="核实",
            match_type="vendor",
            match_pattern=r"unknown\..*corp",
            match_mode="regex",
        )
        comp = Component(
            name="lib-x",
            version="1.0",
            vendor="trusted.vendor",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 0

    def test_prefix_match(self):
        """前缀匹配。"""
        rule = CustomRule(
            rule_id="TEST-004",
            rule_name="Block com.unknown",
            severity="medium",
            priority=35,
            description="禁止 com.unknown 前缀",
            recommendation="替换",
            match_type="vendor",
            match_pattern="com.unknown",
            match_mode="prefix",
        )
        comp = Component(
            name="lib-y",
            version="1.0",
            vendor="com.unknown.package",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1

    def test_suffix_match(self):
        """后缀匹配。"""
        rule = CustomRule(
            rule_id="TEST-005",
            rule_name="Block .malicious",
            severity="critical",
            priority=35,
            description="检测恶意后缀",
            recommendation="移除",
            match_type="component_name",
            match_pattern=".malicious",
            match_mode="suffix",
        )
        comp = Component(name="some.malicious", version="1.0")
        findings = rule.analyze(comp, {})
        assert len(findings) == 1

    def test_vendor_match(self):
        """厂商匹配。"""
        rule = CustomRule(
            rule_id="TEST-006",
            rule_name="Block evil corp",
            severity="high",
            priority=35,
            description="禁止 evil corp 组件",
            recommendation="替换",
            match_type="vendor",
            match_pattern="evil-corp",
            match_mode="exact",
        )
        comp = Component(
            name="evil-tool",
            version="1.0",
            vendor="evil-corp",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1

    def test_language_match(self):
        """语言匹配。"""
        rule = CustomRule(
            rule_id="TEST-007",
            rule_name="Block Python 2",
            severity="info",
            priority=35,
            description="Python 2 已停止维护",
            recommendation="迁移到 Python 3",
            match_type="language",
            match_pattern="python2",
            match_mode="exact",
        )
        comp = Component(
            name="py2-lib",
            version="1.0",
            language="python2",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1

    def test_license_match(self):
        """许可证匹配（使用 license_name）。"""
        rule = CustomRule(
            rule_id="TEST-008",
            rule_name="Block AGPL",
            severity="high",
            priority=35,
            description="AGPL 许可证",
            recommendation="替换",
            match_type="license",
            match_pattern="AGPL",
            match_mode="prefix",
        )
        comp = Component(
            name="agpl-lib",
            version="1.0",
            license_name="AGPL-3.0-only",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1

    def test_license_match_spdx_id(self):
        """许可证匹配（使用 license_spdx_id 兜底）。"""
        rule = CustomRule(
            rule_id="TEST-009",
            rule_name="Block AGPL",
            severity="high",
            priority=35,
            description="AGPL 许可证",
            recommendation="替换",
            match_type="license",
            match_pattern="AGPL",
            match_mode="prefix",
        )
        comp = Component(
            name="agpl-lib",
            version="1.0",
            license_name="",
            license_spdx_id="AGPL-3.0-only",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1

    def test_license_no_match_empty(self):
        """许可证字段为空时不匹配。"""
        rule = CustomRule(
            rule_id="TEST-010",
            rule_name="Block MIT",
            severity="info",
            priority=35,
            description="MIT 许可证",
            recommendation="无",
            match_type="license",
            match_pattern="MIT",
            match_mode="exact",
        )
        comp = Component(name="no-license", version="1.0", license_name="")
        findings = rule.analyze(comp, {})
        assert len(findings) == 0

    def test_template_variables(self):
        """模板变量替换。"""
        rule = CustomRule(
            rule_id="TEST-011",
            rule_name="Check vendor",
            severity="low",
            priority=35,
            description="使用了来自 {{vendor}} 的组件 {{name}}",
            recommendation="建议核实 {{vendor}} 的组件 {{name}} v{{version}}",
            match_type="vendor",
            match_pattern="some-vendor",
            match_mode="exact",
        )
        comp = Component(
            name="my-lib",
            version="1.2.3",
            vendor="some-vendor",
        )
        findings = rule.analyze(comp, {})
        assert len(findings) == 1
        assert "some-vendor" in findings[0].description
        assert "my-lib" in findings[0].description
        assert "some-vendor" in findings[0].recommendation
        assert "my-lib" in findings[0].recommendation
        assert "1.2.3" in findings[0].recommendation

    def test_unknown_match_type(self):
        """未知匹配类型应返回空。"""
        rule = CustomRule(
            rule_id="TEST-099",
            rule_name="Unknown",
            severity="medium",
            priority=35,
            description="未知类型",
            recommendation="",
            match_type="nonexistent_field",
            match_pattern="anything",
            match_mode="exact",
        )
        comp = Component(name="test", version="1.0")
        findings = rule.analyze(comp, {})
        assert len(findings) == 0

    def test_unknown_match_mode(self):
        """未知匹配模式应返回空。"""
        rule = CustomRule(
            rule_id="TEST-099",
            rule_name="Unknown",
            severity="medium",
            priority=35,
            description="未知模式",
            recommendation="",
            match_type="component_name",
            match_pattern="test",
            match_mode="nonexistent_mode",
        )
        comp = Component(name="test", version="1.0")
        findings = rule.analyze(comp, {})
        assert len(findings) == 0

    def test_severity_defaults_to_medium(self):
        """无效 severity 默认 medium。"""
        rule = CustomRule(
            rule_id="TEST-100",
            rule_name="Bad severity",
            severity="invalid",
            priority=35,
            description="无效级别",
            recommendation="",
            match_type="component_name",
            match_pattern="test",
            match_mode="exact",
        )
        assert rule.severity == "medium"

    def test_all_severity_levels(self):
        """所有 severity 级别均有效。"""
        for sev in ["critical", "high", "medium", "low", "info"]:
            rule = CustomRule(
                rule_id=f"TEST-SEV-{sev}",
                rule_name="Severity test",
                severity=sev,
                priority=35,
                description=f"Severity {sev}",
                recommendation="",
                match_type="component_name",
                match_pattern="test",
                match_mode="exact",
            )
            assert rule.severity == sev


class TestCustomRuleLoader:
    """测试 CustomRuleLoader。"""

    def test_load_yaml_file(self):
        """加载 YAML 规则文件。"""
        content = """
rules:
  - rule_id: "YAML-001"
    rule_name: "YAML test rule"
    severity: "medium"
    priority: 35
    description: "test"
    recommendation: "fix"
    match:
      type: "component_name"
      pattern: "lodash"
      mode: "exact"
"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", delete=False, encoding="utf-8"
        ) as f:
            f.write(content)
            tmp_path = f.name

        try:
            loader = CustomRuleLoader(os.path.dirname(tmp_path))
            rules = loader.load_all()
            assert len(rules) == 1
            assert rules[0].rule_id == "YAML-001"
            assert rules[0].rule_name == "YAML test rule"
        finally:
            os.unlink(tmp_path)

    def test_load_yaml_yml_extension(self):
        """加载 .yml 扩展名的规则文件。"""
        content = """
rules:
  - rule_id: "YML-001"
    rule_name: "YML test"
    severity: "high"
    priority: 35
    description: "test"
    recommendation: "fix"
    match:
      type: "license"
      pattern: "MIT"
      mode: "exact"
"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yml", delete=False, encoding="utf-8"
        ) as f:
            f.write(content)
            tmp_path = f.name

        try:
            loader = CustomRuleLoader(os.path.dirname(tmp_path))
            rules = loader.load_all()
            assert len(rules) == 1
            assert rules[0].rule_id == "YML-001"
        finally:
            os.unlink(tmp_path)

    def test_load_json_file(self):
        """加载 JSON 规则文件。"""
        data = {
            "rules": [
                {
                    "rule_id": "JSON-001",
                    "rule_name": "JSON test rule",
                    "severity": "low",
                    "priority": 35,
                    "description": "test json",
                    "recommendation": "fix json",
                    "match": {
                        "type": "component_name",
                        "pattern": "lodash",
                        "mode": "exact",
                    },
                }
            ]
        }
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(data, f, ensure_ascii=False)
            tmp_path = f.name

        try:
            loader = CustomRuleLoader(os.path.dirname(tmp_path))
            rules = loader.load_all()
            assert len(rules) == 1
            assert rules[0].rule_id == "JSON-001"
        finally:
            os.unlink(tmp_path)

    def test_load_multiple_files(self):
        """加载多个规则文件。"""
        data1 = {
            "rules": [
                {
                    "rule_id": "FILE1-001",
                    "rule_name": "File 1 rule",
                    "severity": "medium",
                    "priority": 35,
                    "description": "from file1",
                    "recommendation": "",
                    "match": {
                        "type": "component_name",
                        "pattern": "foo",
                        "mode": "exact",
                    },
                }
            ]
        }
        data2 = {
            "rules": [
                {
                    "rule_id": "FILE2-001",
                    "rule_name": "File 2 rule",
                    "severity": "high",
                    "priority": 35,
                    "description": "from file2",
                    "recommendation": "",
                    "match": {
                        "type": "component_name",
                        "pattern": "bar",
                        "mode": "exact",
                    },
                }
            ]
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "file1.yaml"), "w") as f:
                yaml.dump(data1, f)
            with open(os.path.join(tmpdir, "file2.yaml"), "w") as f:
                yaml.dump(data2, f)

            loader = CustomRuleLoader(tmpdir)
            rules = loader.load_all()
            assert len(rules) == 2
            rule_ids = {r.rule_id for r in rules}
            assert rule_ids == {"FILE1-001", "FILE2-001"}

    def test_invalid_file_skipped(self):
        """无效文件应被跳过并记录警告。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            # 创建有效文件
            data = {
                "rules": [
                    {
                        "rule_id": "VALID-001",
                        "rule_name": "Valid",
                        "severity": "medium",
                        "priority": 35,
                        "description": "valid",
                        "recommendation": "",
                        "match": {
                            "type": "component_name",
                            "pattern": "x",
                            "mode": "exact",
                        },
                    }
                ]
            }
            with open(os.path.join(tmpdir, "valid.yaml"), "w") as f:
                yaml.dump(data, f)

            # 创建无效文件（非 YAML/JSON 扩展名）
            with open(os.path.join(tmpdir, "readme.txt"), "w") as f:
                f.write("not a rule file")

            # 创建损坏的 YAML 文件
            with open(os.path.join(tmpdir, "broken.yaml"), "w") as f:
                f.write(": invalid yaml :: [\n")

            loader = CustomRuleLoader(tmpdir)
            rules = loader.load_all()
            # 应只加载 valid.yaml，跳过 .txt 和 broken.yaml
            assert len(rules) == 1
            assert rules[0].rule_id == "VALID-001"

    def test_directory_not_found(self):
        """目录不存在应抛出 FileNotFoundError。"""
        with pytest.raises(FileNotFoundError):
            loader = CustomRuleLoader("/nonexistent/path")
            loader.load_all()

    def test_empty_directory(self):
        """空目录返回空列表。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            loader = CustomRuleLoader(tmpdir)
            rules = loader.load_all()
            assert rules == []

    def test_skips_unsupported_extensions(self):
        """跳过不支持扩展名的文件。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "rules.csv"), "w") as f:
                f.write("rule_id,rule_name\n")
            with open(os.path.join(tmpdir, "rules.xml"), "w") as f:
                f.write("<rules></rules>")

            loader = CustomRuleLoader(tmpdir)
            rules = loader.load_all()
            assert rules == []


class TestCustomRulesIntegration:
    """自定义规则集成测试。"""

    def test_pipeline_with_custom_rules(self):
        """Pipeline 集成自定义规则。"""
        pipeline = Pipeline()

        # 注册一个自定义规则
        custom_rule = CustomRule(
            rule_id="INTEG-001",
            rule_name="Integration test",
            severity="high",
            priority=35,
            description="集成测试",
            recommendation="修复",
            match_type="component_name",
            match_pattern="lodash",
            match_mode="exact",
        )
        pipeline.register_rule(custom_rule)

        # 用匹配的组件运行
        comp = Component(name="lodash", version="4.17.21")
        from opensca_scanner.core.models import OpenSCAResult

        result = OpenSCAResult(components=[comp])
        enhanced_components, all_findings = pipeline.run(result)

        assert len(all_findings) == 1
        assert all_findings[0].rule_id == "INTEG-001"
        assert len(enhanced_components) == 1
        assert len(enhanced_components[0].findings) == 1

    def test_pipeline_with_custom_rules_no_match(self):
        """Pipeline 中自定义规则不匹配。"""
        pipeline = Pipeline()

        custom_rule = CustomRule(
            rule_id="INTEG-002",
            rule_name="No match",
            severity="medium",
            priority=35,
            description="不应匹配",
            recommendation="",
            match_type="component_name",
            match_pattern="lodash",
            match_mode="exact",
        )
        pipeline.register_rule(custom_rule)

        comp = Component(name="express", version="4.0.0")
        from opensca_scanner.core.models import OpenSCAResult

        result = OpenSCAResult(components=[comp])
        enhanced_components, all_findings = pipeline.run(result)

        assert len(all_findings) == 0
        assert len(enhanced_components) == 1
        assert len(enhanced_components[0].findings) == 0

    def test_load_custom_rules_from_directory(self):
        """通过 load_custom_rules 从目录加载。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            data = {
                "rules": [
                    {
                        "rule_id": "DIR-001",
                        "rule_name": "From directory",
                        "severity": "medium",
                        "priority": 35,
                        "description": "loaded from dir",
                        "recommendation": "",
                        "match": {
                            "type": "component_name",
                            "pattern": "test-lib",
                            "mode": "exact",
                        },
                    }
                ]
            }
            with open(os.path.join(tmpdir, "test_rules.yaml"), "w") as f:
                yaml.dump(data, f)

            pipeline = Pipeline()
            pipeline.load_custom_rules(tmpdir)

            assert len(pipeline.rules) == 1
            assert pipeline.rules[0].rule_id == "DIR-001"

            comp = Component(name="test-lib", version="1.0")
            from opensca_scanner.core.models import OpenSCAResult

            result = OpenSCAResult(components=[comp])
            _, all_findings = pipeline.run(result)
            assert len(all_findings) == 1

    def test_custom_rule_priority_sorting(self):
        """自定义规则按 priority 排序。"""
        pipeline = Pipeline()

        rule_a = CustomRule(
            rule_id="A-001",
            rule_name="Priority 50",
            severity="medium",
            priority=50,
            description="",
            recommendation="",
            match_type="component_name",
            match_pattern="test",
            match_mode="exact",
        )
        rule_b = CustomRule(
            rule_id="B-001",
            rule_name="Priority 30",
            severity="high",
            priority=30,
            description="",
            recommendation="",
            match_type="component_name",
            match_pattern="test",
            match_mode="exact",
        )

        pipeline.register_rule(rule_a)
        pipeline.register_rule(rule_b)

        assert pipeline.rules[0].rule_id == "B-001"  # priority 30
        assert pipeline.rules[1].rule_id == "A-001"  # priority 50


class TestCustomRuleCLI:
    """测试 CLI 与自定义规则集成。"""

    @pytest.fixture
    def runner(self):
        from typer.testing import CliRunner
        return CliRunner()

    def test_cli_with_custom_rules(self, runner):
        """CLI 传递 --custom-rules 参数。"""
        from opensca_scanner.cli.entry import app
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmpdir:
            # 创建自定义规则文件
            data = {
                "rules": [
                    {
                        "rule_id": "CLI-001",
                        "rule_name": "CLI test",
                        "severity": "medium",
                        "priority": 35,
                        "description": "CLI 自定义规则",
                        "recommendation": "修复",
                        "match": {
                            "type": "component_name",
                            "pattern": "lodash",
                            "mode": "exact",
                        },
                    }
                ]
            }
            rules_dir = os.path.join(tmpdir, "custom_rules")
            os.makedirs(rules_dir)
            with open(os.path.join(rules_dir, "test.yaml"), "w") as f:
                yaml.dump(data, f)

            # Mock ScanEngine 以验证 custom_rules_path 被传递
            with patch(
                "opensca_scanner.cli.entry.ScanEngine"
            ) as mock_engine_cls:
                mock_engine = MagicMock()
                mock_report = MagicMock()
                mock_report.total_components = 0
                mock_report.all_findings = []
                mock_report.overall_score = 0.0
                mock_report.overall_level = "none"
                mock_engine.run.return_value = mock_report
                mock_engine_cls.return_value = mock_engine

                result = runner.invoke(
                    app,
                    [
                        "scan",
                        "/test/path",
                        "--format", "json",
                        "-o", tmpdir,
                        "--custom-rules", rules_dir,
                    ],
                )
                assert result.exit_code == 0

                # 验证 ScanEngine 初始化时 custom_rules_path 被传递
                _, kwargs = mock_engine_cls.call_args
                assert kwargs["custom_rules_path"] == rules_dir

    def test_cli_default_no_custom_rules(self, runner):
        """不指定 --custom-rules 不应影响现有功能。"""
        from opensca_scanner.cli.entry import app
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmpdir:
            with patch(
                "opensca_scanner.cli.entry.ScanEngine"
            ) as mock_engine_cls:
                mock_engine = MagicMock()
                mock_report = MagicMock()
                mock_report.total_components = 3
                mock_report.all_findings = []
                mock_report.overall_score = 85.0
                mock_report.overall_level = "low"
                mock_engine.run.return_value = mock_report
                mock_engine_cls.return_value = mock_engine

                result = runner.invoke(
                    app,
                    [
                        "scan",
                        "/test/path",
                        "--format", "json",
                        "-o", tmpdir,
                    ],
                )
                assert result.exit_code == 0

                # 验证 custom_rules_path 默认为空字符串
                _, kwargs = mock_engine_cls.call_args
                assert kwargs["custom_rules_path"] == ""

    def test_scan_engine_custom_rules(self):
        """ScanEngine 集成自定义规则。"""
        from opensca_scanner.cli.scan_engine import ScanEngine

        with tempfile.TemporaryDirectory() as tmpdir:
            # 创建自定义规则文件
            data = {
                "rules": [
                    {
                        "rule_id": "ENGINE-001",
                        "rule_name": "Engine test",
                        "severity": "high",
                        "priority": 35,
                        "description": "引擎测试",
                        "recommendation": "修复",
                        "match": {
                            "type": "component_name",
                            "pattern": "lodash",
                            "mode": "exact",
                        },
                    }
                ]
            }
            rules_dir = os.path.join(tmpdir, "custom_rules")
            os.makedirs(rules_dir)
            with open(os.path.join(rules_dir, "test.yaml"), "w") as f:
                yaml.dump(data, f)

            engine = ScanEngine(
                mock=True,
                custom_rules_path=rules_dir,
                enable_cn_vuln=False,
                enable_malicious=False,
                enable_source_risk=False,
                enable_version_policy=False,
                enable_license_check=False,
            )

            pipeline = engine._create_pipeline()
            assert any(r.rule_id == "ENGINE-001" for r in pipeline.rules)
