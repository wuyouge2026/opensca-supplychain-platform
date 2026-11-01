"""G-15/G-16/G-17 单元测试（合规映射 / 结论阈值 / 扫描范围）。"""

import pytest

from opensca_scanner.core.compliance_frameworks import evaluate
from opensca_scanner.core.verdict import compute_verdict


class TestComplianceFrameworks:
    def test_unknown_framework_skipped(self):
        out = evaluate(["no-such-framework"], [], {})
        assert out == {"frameworks": [], "uncovered_total": 0}

    def test_cra_sbom_covered_by_components(self):
        out = evaluate(["eu-cra"], [], {"detector_status": {}, "total_components": 5})
        cra = out["frameworks"][0]
        sbom = next(c for c in cra["controls"] if "SBOM" in c["title"])
        assert sbom["covered"] is True

    def test_ssdf_reachability_from_rule_prefix(self):
        findings = [{"rule_id": "vulnerability.cvss_9_10"}]
        out = evaluate(["nist-ssdf"], findings, {"detector_status": {"cnVuln": {"state": "ready"}}})
        ssdf = out["frameworks"][0]
        pw4 = next(c for c in ssdf["controls"] if c["id"] == "PW.4")
        assert pw4["covered"] is True

    def test_uncovered_reported_honestly(self):
        out = evaluate(["nist-ssdf"], [], {"detector_status": {}})
        ssdf = out["frameworks"][0]
        uncovered = [c for c in ssdf["controls"] if not c["covered"]]
        assert uncovered, "空扫描必须如实暴露未覆盖条款"
        assert out["uncovered_total"] == len(uncovered)

    def test_gb_mapping_exists(self):
        out = evaluate(["gb-djbh2"], [{"rule_id": "license.incompatible"}],
                       {"detector_status": {"sourceRisk": {}}})
        assert out["frameworks"][0]["name"].startswith("GB/T 22239")


class TestVerdict:
    def test_pass_when_clean(self):
        v = compute_verdict({"critical": 0, "high": 0, "medium": 1})
        assert v["level"] == "pass"

    def test_block_on_critical_default(self):
        v = compute_verdict({"critical": 1, "high": 0})
        assert v["level"] == "block"
        assert "严重" in v["reason"]

    def test_warn_on_high_default(self):
        v = compute_verdict({"critical": 0, "high": 2})
        assert v["level"] == "warn"

    def test_custom_thresholds(self):
        v = compute_verdict(
            {"critical": 0, "high": 5, "medium": 0},
            {"block_severity": "high", "block_max": 10, "warn_severity": "high", "warn_max": 10},
        )
        assert v["level"] == "pass"  # 全部阈值内

    def test_custom_warn_threshold(self):
        v = compute_verdict(
            {"critical": 0, "high": 5, "medium": 0},
            {"block_severity": "critical", "block_max": 0,
             "warn_severity": "high", "warn_max": 2},
        )
        assert v["level"] == "warn"  # 无 critical 不 block；high=5 > warn_max=2

    def test_counts_aggregate_above_severity(self):
        # block_severity=high 时 critical+high 合并计数
        v = compute_verdict(
            {"critical": 1, "high": 0},
            {"block_severity": "high", "block_max": 0},
        )
        assert v["level"] == "block"


class TestDirectDependencyRefs:
    """G-17 回归：trivy uuid 两层图（根→清单→包）必须能取到直接依赖键。"""

    def test_two_layer_uuid_graph(self):
        from opensca_scanner.cli.scan_engine import _direct_dependency_refs

        doc = {
            "metadata": {"component": {"bom-ref": "uuid-root", "name": "p2-probe"}},
            "components": [
                {"bom-ref": "uuid-manifest-pom", "name": "pom.xml", "type": "file"},
                {"bom-ref": "uuid-manifest-pkg", "name": "package.json", "type": "file"},
                {"bom-ref": "uuid-log4j", "name": "org.apache.logging.log4j:log4j-core",
                 "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
                {"bom-ref": "uuid-lodash", "name": "lodash", "version": "4.17.20",
                 "purl": "pkg:npm/lodash@4.17.20"},
                {"bom-ref": "uuid-debug", "name": "debug", "version": "4.3.4",
                 "purl": "pkg:npm/debug@4.3.4"},
            ],
            "dependencies": [
                {"ref": "uuid-root", "dependsOn": ["uuid-manifest-pom", "uuid-manifest-pkg"]},
                {"ref": "uuid-manifest-pom", "dependsOn": ["uuid-log4j"]},
                {"ref": "uuid-manifest-pkg", "dependsOn": ["uuid-lodash", "uuid-debug"]},
            ],
        }
        keys = _direct_dependency_refs(doc)
        # 两跳后的直接依赖：log4j-core、lodash、debug（transitive 才会被剔出）
        assert any("log4j-core@2.14.1" in k for k in keys)
        assert any("lodash@4.17.20" in k for k in keys)
        assert any("debug@4.3.4" in k for k in keys)

    def test_missing_graph_returns_empty(self):
        from opensca_scanner.cli.scan_engine import _direct_dependency_refs

        assert _direct_dependency_refs({"metadata": {}}) == set()
        assert _direct_dependency_refs(None) == set()
