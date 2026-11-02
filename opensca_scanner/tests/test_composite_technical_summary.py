# -*- coding: utf-8 -*-
"""技术摘要重构单测：从 findings 重构 technical 摘要（口径经 core/scoring，不新增评分）。

对应计划任务 7 的 Python 侧支撑：spring 只传 findings 原始行，评分/等级/雷达全部由
ScoreCalculator 单一实现产出（CON-1）；代码类发现（secret 等）不入组件分组，
但保留在 severity_counts 与透传 findings 中（与 facts_source 的组件口径一致）。
"""
from __future__ import annotations

from opensca_scanner.core.models import Finding
from opensca_scanner.core.report.composite.technical_summary import build_technical_summary


def _f(category: str, component: str = "axios@0.18.0", rule_id: str = "VULN_001",
       severity: str = "high", description: str = "测试发现") -> Finding:
    return Finding(rule_id=rule_id, rule_name="规则", category=category, severity=severity,
                   description=description, component_name=component)


def test_empty_findings_yield_zero_risk():
    """无发现 → 全 0、无风险（组件分组空、透传 findings 空）。"""
    s = build_technical_summary([])
    assert s["overall_score"] == 0.0
    assert s["overall_label"] == "无风险"
    assert s["total_components"] == 0
    assert s["severity_counts"] == {}
    assert s["findings"] == []
    assert set(s["radar"]) == {"malicious", "vulnerability", "source_risk",
                               "version_policy", "license", "deprecated"}


def test_component_findings_produce_score_and_components():
    """组件类发现 → 总分>0、组件数正确、severity_counts 全量。"""
    findings = [
        _f("vulnerability", "axios@0.18.0", severity="critical", rule_id="VULN_001"),
        _f("vulnerability", "lodash@4.17.10", severity="high", rule_id="VULN_002"),
        _f("license", "lodash@4.17.10", rule_id="LICENSE_CHECK_001", severity="medium"),
    ]
    s = build_technical_summary(findings)
    assert s["overall_score"] > 0
    assert s["overall_label"] in {"无风险", "低风险", "中风险", "高风险", "极危"}
    assert s["total_components"] == 2
    assert s["severity_counts"] == {"critical": 1, "high": 1, "medium": 1}
    assert len(s["components"]) == 2
    names = {c["name"] for c in s["components"]}
    assert names == {"axios", "lodash"}


def test_code_scan_findings_stay_out_of_components_but_in_counts():
    """secret/代码类发现（component_name 为文件路径）不入组件分组，保留在计数与透传。"""
    findings = [
        _f("vulnerability", "axios@0.18.0"),
        _f("secret", "src/config.py", rule_id="SECRET_001"),
    ]
    s = build_technical_summary(findings)
    assert s["total_components"] == 1
    assert s["severity_counts"].get("high") == 2
    assert len(s["findings"]) == 2            # 全量透传（交叉印证 C3 需要 secret）


def test_recommendations_rank_by_base_score():
    """修复建议按基础分降序并映射 P0-P3（恶意包 95→P0 在前）。"""
    findings = [
        _f("vulnerability", "lodash@4.17.10", rule_id="VULN_002", severity="high"),
        _f("malicious", "event-stream@3.3.4", rule_id="MALICIOUS_001", severity="critical"),
    ]
    s = build_technical_summary(findings)
    recs = s["recommendations"]
    assert recs, "应有修复建议"
    assert recs[0]["priority"] == "P0"
    assert "event-stream" in recs[0]["component"]


def test_recommendations_without_rule_score_fall_to_p3():
    """rule_id 不在规则表且严重度为 info（兜底 5 分）→ P3（不丢建议）。"""
    s = build_technical_summary(
        [_f("vulnerability", "a@1.0", rule_id="UNKNOWN_X", severity="info")])
    assert s["recommendations"][0]["priority"] == "P3"
