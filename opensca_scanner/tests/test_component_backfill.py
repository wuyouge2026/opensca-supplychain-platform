"""组件清单反推的单元测试。

背景：组件枚举原本只依赖 opensca-cli。当它不可用时，扫描能出风险却出不了组件清单
（资产中心/SBOM 组件数恒为 0）。这里锁定「用 trivy/osv-scanner/depreach 的漏洞结果
反推组件」的规则：去重口径、元数据来源、以及不把代码级发现误当组件。
"""

from opensca_scanner.cli.scan_engine import backfill_components_from_findings
from opensca_scanner.core.models import Component, EnhancedComponent, Finding


def _finding(
    name: str,
    version: str,
    source: str = "trivy",
    pkg_type: str = "npm",
    pkg_path: str = "package-lock.json",
    rule_id: str = "CVE-2021-0001",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_name=rule_id,
        category="vulnerability",
        severity="high",
        description=f"{name} 存在漏洞",
        extra_data={"source": source, "pkg_type": pkg_type, "pkg_path": pkg_path},
        component_name=name,
        component_version=version,
    )


def test_backfill_creates_components_when_cli_gives_none():
    components: list[EnhancedComponent] = []

    result = backfill_components_from_findings(
        components,
        [_finding("lodash", "4.17.20"), _finding("axios", "0.21.1")],
    )

    assert len(result) == 2
    by_name = {ec.component.name: ec for ec in result}
    assert by_name["lodash"].component.version == "4.17.20"
    # 语言/路径来自 finding 的 extra_data，不猜
    assert by_name["lodash"].component.language == "npm"
    assert by_name["lodash"].component.paths == ["package-lock.json"]
    # 反推来源留痕，便于排查数据来历
    assert by_name["lodash"].component.raw_metadata["backfilled_from_findings"] is True
    assert by_name["lodash"].component.raw_metadata["component_source"] == "trivy"


def test_backfill_groups_multiple_findings_into_one_component():
    components: list[EnhancedComponent] = []

    result = backfill_components_from_findings(
        components,
        [
            _finding("PyYAML", "5.1", rule_id="CVE-A"),
            _finding("PyYAML", "5.1", rule_id="CVE-B"),
            _finding("PyYAML", "5.1", rule_id="CVE-C"),
        ],
    )

    assert len(result) == 1
    assert len(result[0].findings) == 3
    assert {f.rule_id for f in result[0].findings} == {"CVE-A", "CVE-B", "CVE-C"}


def test_backfill_keeps_existing_components_untouched():
    existing_component = Component(name="lodash", version="4.17.21", language="npm")
    components = [EnhancedComponent(component=existing_component)]

    result = backfill_components_from_findings(
        components,
        [
            _finding("lodash", "4.17.21"),   # 已在清单里：不重复添加
            _finding("lodash", "4.17.20"),   # 不同版本：是另一个组件
        ],
    )

    assert len(result) == 2
    assert result[0].component is existing_component
    assert {ec.component.version for ec in result} == {"4.17.21", "4.17.20"}


def test_backfill_ignores_code_level_findings():
    """semgrep/jelly 的发现是文件级的，没有包版本，不能拿来造组件。"""
    components: list[EnhancedComponent] = []

    result = backfill_components_from_findings(
        components,
        [
            Finding(
                rule_id="javascript.lang.security.audit.exec",
                rule_name="exec",
                category="source_risk",
                severity="high",
                description="代码中使用 exec",
                extra_data={"source": "semgrep", "file_path": "src/index.js"},
                component_name="index.js",
                component_version="",
            ),
            _finding("express", "4.16.0", source="osv-scanner", pkg_type="", pkg_path=""),
        ],
    )

    assert [ec.component.name for ec in result] == ["express"]
    # osv-scanner 用 ecosystem 字段；缺失时留空而不是编一个
    assert result[0].component.language == ""


def test_backfill_accepts_combined_engine_sources():
    """去重后同一漏洞可能来自多个引擎（source 形如 osv-scanner+trivy），不能被当成未知来源过滤掉。"""
    components: list[EnhancedComponent] = []

    result = backfill_components_from_findings(
        components,
        [_finding("axios", "0.21.1", source="osv-scanner+trivy")],
    )

    assert [ec.component.name for ec in result] == ["axios"]


def test_backfill_keeps_unversioned_package_as_unknown():
    components: list[EnhancedComponent] = []

    result = backfill_components_from_findings(components, [_finding("minimist", "")])

    assert result[0].component.version == "unknown"


def test_backfill_noop_when_no_findings():
    components = [EnhancedComponent(component=Component(name="lodash", version="1.0.0"))]

    result = backfill_components_from_findings(components, [])

    assert len(result) == 1
