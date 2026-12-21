#!/usr/bin/env python3
"""用 Python 版 opensca_scanner 生成 Go golden 期望报告。

用途：在 Go 迁移期间（INV-7 双轨修复同步）确保 Go 扫描核心与 Python 的
发现集合、严重程度、评分、组件清单一致。仅在更新夹具时手工运行：

    python opensca/go/internal/scan/testdata/gen_golden.py

输出：同目录 golden_expected.json（JSONRenderer.render_to_dict 形态）。
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INPUTS = ROOT / "inputs"
RULES = ROOT / "rules"
OUT = ROOT / "golden_expected.json"

os.environ.pop("OPENSCA_LIBPACK_ROOT", None)

from opensca_scanner.cli.scan_engine import (  # noqa: E402
    backfill_components_from_findings,
    components_from_dependency_document,
)
from opensca_scanner.core.aggregator.result_merger import (  # noqa: E402
    ResultMerger,
    normalize_severity,
)
from opensca_scanner.core.aggregator.sarif_reader import parse_sarif  # noqa: E402
from opensca_scanner.core.engines.osvscanner_engine import OSVScannerEngine  # noqa: E402
from opensca_scanner.core.engines.semgrep_engine import SemgrepEngine  # noqa: E402
from opensca_scanner.core.engines.trivy_engine import TrivyEngine  # noqa: E402
from opensca_scanner.core.engines.zizmor_engine import ZizmorEngine  # noqa: E402
from opensca_scanner.core.models import DimensionScores, OpenSCAResult, Report  # noqa: E402
from opensca_scanner.core.pipeline import Pipeline  # noqa: E402
from opensca_scanner.core.report.json_renderer import JSONRenderer  # noqa: E402
from opensca_scanner.core.rules.cn_vuln import CNVulnRule  # noqa: E402
from opensca_scanner.core.rules.license_check import LicenseCheckRule  # noqa: E402
from opensca_scanner.core.rules.license_compatibility import LicenseCompatibilityRule  # noqa: E402
from opensca_scanner.core.rules.malicious import MaliciousRule  # noqa: E402
from opensca_scanner.core.rules.source_risk import SourceRiskRule  # noqa: E402
from opensca_scanner.core.rules.version_policy import VersionPolicyRule  # noqa: E402
from opensca_scanner.core.scoring.calculator import ScoreCalculator  # noqa: E402


def build_golden() -> dict:
    doc = json.loads((INPUTS / "dependency_doc.json").read_text(encoding="utf-8"))
    opensca_result = OpenSCAResult(
        components=components_from_dependency_document(doc),
        raw_json={},
    )
    calculator = ScoreCalculator()

    # 1. 默认规则（顺序与 create_default_pipeline 一致；LicenseCompatibility 在无
    #    许可证字段时不产出，包含它以验证 Go 省略该规则不会引入差异）。
    pipeline = Pipeline()
    pipeline.register_rule(CNVulnRule(db_path=str(RULES / "cn_vuln_db.json")))
    pipeline.register_rule(MaliciousRule(blacklist_path=str(RULES / "malicious_packages.json")))
    pipeline.register_rule(SourceRiskRule(domain_list_path=str(RULES / "source_risk_domains.json")))
    pipeline.register_rule(VersionPolicyRule())
    pipeline.register_rule(LicenseCheckRule(license_db_path=str(RULES / "license_db.json")))
    pipeline.register_rule(LicenseCompatibilityRule())
    enhanced, all_findings = pipeline.run(opensca_result)

    merger = ResultMerger()

    # 2. trivy
    trivy_items = TrivyEngine(trivy_path="trivy")._parse_output(
        (INPUTS / "trivy.json").read_text(encoding="utf-8")
    )
    trivy_findings = merger.merge_to_findings(trivy_items, calculator)
    all_findings.extend(trivy_findings)
    trivy_by_pkg: dict[str, list] = {}
    for f in trivy_findings:
        trivy_by_pkg.setdefault(f.component_name, []).append(f)
    for ec in enhanced:
        if ec.component.name in trivy_by_pkg:
            ec.findings.extend(trivy_by_pkg[ec.component.name])

    # 3. semgrep
    semgrep_items = SemgrepEngine(semgrep_path="semgrep")._parse_output(
        (INPUTS / "semgrep.json").read_text(encoding="utf-8")
    )
    semgrep_findings = merger.merge_to_findings_semgrep(semgrep_items, calculator)
    all_findings.extend(semgrep_findings)
    semgrep_by_file: dict[str, list] = {}
    for f in semgrep_findings:
        semgrep_by_file.setdefault(f.extra_data.get("file_path", ""), []).append(f)
    for ec in enhanced:
        for comp_path in ec.component.paths:
            if os.path.normpath(comp_path) in semgrep_by_file:
                ec.findings.extend(semgrep_by_file[os.path.normpath(comp_path)])
                break

    # 4. osv-scanner
    osv_items = OSVScannerEngine(osvscanner_path="osv-scanner")._parse_output(
        (INPUTS / "osv.json").read_text(encoding="utf-8")
    )
    osv_findings = merger.merge_to_findings_osvscanner(osv_items, calculator)
    all_findings.extend(osv_findings)
    osv_by_pkg: dict[str, list] = {}
    for f in osv_findings:
        osv_by_pkg.setdefault(f.component_name, []).append(f)
    for ec in enhanced:
        if ec.component.name in osv_by_pkg:
            ec.findings.extend(osv_by_pkg[ec.component.name])

    # 5. zizmor（SARIF → 路径还原 → Finding）
    project_root = Path("testdata/project")
    target = project_root / ".github" / "workflows"
    sarif = json.loads((INPUTS / "zizmor.sarif").read_text(encoding="utf-8"))
    cicd_items = parse_sarif(sarif, source="zizmor", category="cicd")
    for item in cicd_items:
        item["file_path"] = ZizmorEngine._resolve_report_path(
            str(item.get("file_path") or ""), project_root, target
        )
    cicd_findings = merger.merge_to_findings_cicd(cicd_items, calculator)
    all_findings.extend(cicd_findings)

    # 6. 去重（与 ScanEngine.run 4a 一致，standard）
    component_keys = set()
    for ec in enhanced:
        for finding in ec.findings:
            component_keys.add(
                (finding.rule_id, finding.component_name, finding.component_version)
            )
    project_level_findings = [
        f
        for f in all_findings
        if (f.rule_id, f.component_name, f.component_version) not in component_keys
    ]
    for ec in enhanced:
        ec.findings = merger.deduplicate_findings(ec.findings, strategy="standard")
    all_findings = []
    for ec in enhanced:
        all_findings.extend(ec.findings)
    all_findings.extend(
        merger.deduplicate_findings(project_level_findings, strategy="standard")
    )

    # 7. 组件反推 + 严重程度归一
    enhanced = backfill_components_from_findings(enhanced, all_findings)
    for finding in all_findings:
        finding.severity = normalize_severity(finding.severity)

    # 8. 重新评分
    for ec in enhanced:
        ec.risk_score = calculator.calculate_component_score(ec.findings)
        from opensca_scanner.core.scoring.calculator import get_severity_label

        ec.risk_level = get_severity_label(ec.risk_score)
    overall_score, overall_level = calculator.calculate_project_score(enhanced)
    dim = calculator.calculate_dimension_scores(all_findings)
    dimension_scores = DimensionScores(
        malicious_risk=dim.get("malicious", 0.0),
        vulnerability_density=dim.get("vulnerability", 0.0),
        source_risk=dim.get("source_risk", 0.0),
        version_policy=dim.get("version_policy", 0.0),
        license_risk=dim.get("license", 0.0),
        deprecated=dim.get("deprecated", 0.0),
        exploit_difficulty=dim.get("exploit", 0.0),
    )

    # 9. Report + JSONRenderer
    sbom_entries = []
    for ec in enhanced:
        comp = ec.component
        sbom_entries.append(
            {
                "name": comp.name,
                "vendor": comp.vendor,
                "version": comp.version,
                "license_name": comp.license_name,
                "license_spdx_id": comp.license_spdx_id,
                "purl": comp.purl,
                "paths": comp.paths,
            }
        )
    vulnerable_components = sum(
        1
        for ec in enhanced
        if any(f.category == "vulnerability" for f in ec.findings)
        or ec.matched_vulnerabilities
    )
    report = Report(
        project_name="project",
        scan_time=datetime(2026, 1, 1, 0, 0, 0),
        engine_version="1.0.0",
        total_components=len(enhanced),
        vulnerable_components=vulnerable_components,
        overall_score=overall_score,
        overall_level=overall_level,
        dimension_scores=dimension_scores,
        enhanced_components=enhanced,
        all_findings=all_findings,
        sbom_entries=sbom_entries,
        tool_name="OpenSCA Scanner",
        tool_version="1.0.0",
    )
    return JSONRenderer().render_to_dict(report)


def main() -> int:
    payload = build_golden()
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"golden written: {OUT}")
    print(
        f"components={payload['summary']['total_components']} "
        f"findings={payload['summary']['total_findings']} "
        f"score={payload['summary']['overall_score']} level={payload['summary']['overall_level']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
