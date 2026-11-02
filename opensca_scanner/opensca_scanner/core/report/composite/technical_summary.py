"""技术摘要重构：从 findings 原始行重构 technical 摘要（spring 不重算任何评分）。

设计约束（plan.md 任务 7 / CON-1）：

- 评分口径唯一实现：组件分走 ``ScoreCalculator.calculate_component_score``、
  项目分走 ``calculate_project_score``、雷达走 ``calculate_dimension_scores``——
  本模块只做分组与组装，不引入任何新评分公式。
- 代码类发现（secret/code_clone/code_quality/cicd 等，``component_name`` 是文件路径
  而非组件）**不入组件分组**（与 ``checklist.facts_source`` 的组件口径一致，避免
  "命中漏洞的组件数"虚高），但保留在 ``severity_counts`` 与透传 ``findings`` 中
  （交叉印证 C3 与风险计数需要它们）。
- 修复建议 P0-P3 的分级阈值与 HTML 报告一致（≥85 P0 / ≥65 P1 / ≥40 P2 / 其余 P3）；
  基础分来自 ``scoring.get_base_score``，未知规则兜底 P3（不丢建议）。
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from opensca_scanner.core.models import Component, EnhancedComponent, Finding
from opensca_scanner.core.scoring.calculator import (
    SEVERITY_BASE_SCORES,
    ScoreCalculator,
    get_base_score,
    get_severity_label_cn,
)

#: 代码类发现类别（component_name 是文件路径，不参与组件分组）；
#: 与 checklist.facts_source.CODE_SCAN_SOURCES 的来源口径对齐（按 category 表达）
CODE_SCAN_CATEGORIES: frozenset[str] = frozenset({
    "secret", "code_clone", "code_quality", "cicd", "misconfig", "bandit",
    "trufflehog", "gitleaks", "sast",
})

#: 修复建议上限（综合报告列 top，全量清单在技术报告附录）
MAX_RECOMMENDATIONS = 10


def _split_component(raw: str) -> tuple[str, str]:
    """"axios@0.18.0" → ("axios", "0.18.0")；无 @ 视为纯名称（版本未知）。"""
    name, sep, version = raw.rpartition("@")
    if not sep or not name:
        return raw.strip(), ""
    return name.strip(), version.strip()


def _finding_base_score(f: Finding) -> float:
    """建议排序用基础分（与 ScoreCalculator._get_finding_score 的非可达性路径一致）。

    优先级：规则表（rule_id）→ 发现自带 extra_data.base_score → 严重度兜底。
    可达性折扣不适用于建议排序（spring 透传行不含 reachability 明细，
    且排序只需要相对次序）。
    """
    base = get_base_score(f.rule_id)
    base = f.extra_data.get("base_score", base)
    if base == 0.0:
        base = SEVERITY_BASE_SCORES.get(f.severity, 0.0)
    return float(base)


def _priority_of(base_score: float) -> str:
    """与 html_renderer 相同的 P0-P3 分级阈值。"""
    if base_score >= 85:
        return "P0"
    if base_score >= 65:
        return "P1"
    if base_score >= 40:
        return "P2"
    return "P3"


def build_technical_summary(findings: list[Finding]) -> dict[str, Any]:
    """把 spring 透传的 findings 原始行重构为 technical 摘要（payload 契约见
    ``service/routers/internal_composite.py`` 的 ``technical`` 段）。

    Args:
        findings: 技术检测发现（含组件类与代码类）。

    Returns:
        technical 摘要 dict：``overall_score`` / ``overall_label``（中文）/
        ``severity_counts`` / ``radar`` / ``total_components`` / ``components`` /
        ``recommendations`` / ``findings``（原样透传，供交叉印证）。
    """
    calc = ScoreCalculator()
    all_findings = list(findings or [])

    component_findings = [f for f in all_findings if f.category not in CODE_SCAN_CATEGORIES]

    # 组件分组 → EnhancedComponent（评分经 ScoreCalculator，无新公式）
    grouped: dict[str, list[Finding]] = {}
    for f in component_findings:
        grouped.setdefault(f.component_name, []).append(f)
    components: list[EnhancedComponent] = []
    for raw_name, group in grouped.items():
        name, version = _split_component(raw_name)
        components.append(EnhancedComponent(
            component=Component(name=name or raw_name, version=version),
            findings=group,
            risk_score=calc.calculate_component_score(group),
        ))

    score, _label_en = calc.calculate_project_score(components)
    radar = calc.calculate_dimension_scores(all_findings)
    severity_counts = Counter(f.severity for f in all_findings)

    recommendations = sorted(
        all_findings, key=_finding_base_score, reverse=True,
    )[:MAX_RECOMMENDATIONS]
    rec_rows: list[dict[str, Any]] = []
    for f in recommendations:
        name, version = _split_component(f.component_name)
        component = f"{name}@{version}" if version else name
        rec_rows.append({
            "priority": _priority_of(_finding_base_score(f)),
            "component": component or "—",
            "issue": f.description,
            "suggestion": f.recommendation or "升级版本或按规则建议处置",
        })

    return {
        "overall_score": float(score),
        "overall_label": get_severity_label_cn(score),
        "severity_counts": dict(severity_counts),
        "radar": radar,
        "total_components": len(components),
        "components": [
            {
                "name": c.component.name,
                "version": c.component.version,
                "license": c.component.license_name or c.component.license_spdx_id,
                "risk_score": c.risk_score,
                "severity_cn": get_severity_label_cn(c.risk_score),
                "findings_count": len(c.findings),
            }
            for c in sorted(components, key=lambda c: c.risk_score, reverse=True)
        ],
        "recommendations": rec_rows,
        "findings": all_findings,
    }
