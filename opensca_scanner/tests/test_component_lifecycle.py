"""组件生命周期检测规则测试。"""


from opensca_scanner.core.models import Component
from opensca_scanner.core.rules.component_lifecycle import (
    ComponentLifecycleRule,
    _package_matches,
    _version_less_than,
)


class TestVersionComparison:
    """版本比较工具函数测试。"""

    def test_less_than(self):
        assert _version_less_than("1.0.0", "2.0.0") is True

    def test_greater_than(self):
        assert _version_less_than("3.0.0", "2.0.0") is False

    def test_equal(self):
        assert _version_less_than("1.0.0", "1.0.0") is False

    def test_same_major_less(self):
        assert _version_less_than("1.0.0", "1.1.0") is True

    def test_different_lengths(self):
        assert _version_less_than("1.0", "1.0.1") is True

    def test_pre_release(self):
        # 数字部分相等，限定符不参与比较
        assert _version_less_than("2.0.0-alpha", "2.0.0") is False


class TestPackageMatching:
    """包名匹配测试。"""

    def test_exact_match(self):
        assert _package_matches("lodash", "lodash") is True

    def test_case_insensitive(self):
        assert _package_matches("LODASH", "lodash") is True

    def test_prefix_match(self):
        assert _package_matches("golang.org/x/net", "golang.org/x/net") is True

    def test_no_match(self):
        assert _package_matches("express", "lodash") is False


class TestComponentLifecycleRule:
    """生命周期检测规则测试。"""

    def test_rule_id(self):
        rule = ComponentLifecycleRule()
        assert rule.rule_id == "LIFECYCLE-001"

    def test_priority(self):
        rule = ComponentLifecycleRule()
        assert rule.priority == 45  # VersionPolicy 40 和 LicenseCheck 50 之间

    def test_eol_detected(self):
        """检测到已知 EOL 组件。"""
        comp = Component(name="lodash", version="4.17.20", language="javascript")
        rule = ComponentLifecycleRule()
        findings = rule.analyze(comp, {})
        assert len(findings) >= 1
        assert any(f.rule_id == "LIFECYCLE-EOL" for f in findings)

    def test_safe_version_not_detected(self):
        """安全版本不被标记为 EOL。"""
        comp = Component(name="lodash", version="4.17.21", language="javascript")
        rule = ComponentLifecycleRule()
        findings = rule.analyze(comp, {})
        eol_findings = [f for f in findings if f.rule_id == "LIFECYCLE-EOL"]
        assert len(eol_findings) == 0

    def test_python_eol_detected(self):
        """Python EOL 组件检测。"""
        comp = Component(name="requests", version="2.28.0", language="python")
        rule = ComponentLifecycleRule()
        findings = rule.analyze(comp, {})
        eol_findings = [f for f in findings if f.rule_id == "LIFECYCLE-EOL"]
        assert len(eol_findings) == 1

    def test_java_eol_detected(self):
        """Java/Maven EOL 组件检测。"""
        comp = Component(name="log4j-core", version="2.14.0", language="java")
        rule = ComponentLifecycleRule()
        findings = rule.analyze(comp, {})
        eol_findings = [f for f in findings if f.rule_id == "LIFECYCLE-EOL"]
        assert len(eol_findings) == 1

    def test_alpha_version_detected(self):
        """0.x 早期版本检测。"""
        comp = Component(name="new-lib", version="0.5.0", language="python")
        rule = ComponentLifecycleRule()
        findings = rule.analyze(comp, {})
        alpha_findings = [f for f in findings if f.rule_id == "LIFECYCLE-ALPHA"]
        assert len(alpha_findings) == 1

    def test_empty_component_returns_empty(self):
        """空组件返回空列表。"""
        comp = Component(name="", version="")
        rule = ComponentLifecycleRule()
        findings = rule.analyze(comp, {})
        assert len(findings) == 0

    def test_eol_finding_has_recommendation(self):
        """EOL finding 包含升级建议。"""
        comp = Component(name="lodash", version="4.17.20", language="javascript")
        rule = ComponentLifecycleRule()
        findings = rule.analyze(comp, {})
        eol = [f for f in findings if f.rule_id == "LIFECYCLE-EOL"][0]
        assert eol.recommendation != ""
        assert "4.17.21" in eol.recommendation


class TestLifecycleEOLDatabase:
    """EOL 数据库完整性测试。"""

    def test_all_entries_have_required_fields(self):
        from opensca_scanner.core.rules.component_lifecycle import BUILTIN_EOL_DB
        for entry in BUILTIN_EOL_DB:
            assert "ecosystem" in entry
            assert "package" in entry
            assert "max_safe_version" in entry
            assert "eol_date" in entry
            assert "reason" in entry

    def test_known_packages_present(self):
        from opensca_scanner.core.rules.component_lifecycle import BUILTIN_EOL_DB
        packages = [e["package"] for e in BUILTIN_EOL_DB]
        assert "lodash" in packages
        assert "request" in packages
        assert "log4j-core" in packages
        assert "django" in packages


class TestLifecycleCLIIntegration:
    """CLI 集成测试。"""

    def test_cli_flag_exists(self):
        from typer.main import get_command

        from opensca_scanner.cli.entry import app

        # 断言命令的**参数表**，而不是渲染后的 --help 文本：后者受终端宽度影响
        # （CI runner 终端窄时 rich 会把选项名折行，子串断言就会假失败；运行时设 COLUMNS 也救不了，
        #   因为宽在导入期就定下了）
        scan = get_command(app).commands["scan"]
        flags = {opt for param in scan.params for opt in param.opts}
        assert "--enable-lifecycle-check" in flags
