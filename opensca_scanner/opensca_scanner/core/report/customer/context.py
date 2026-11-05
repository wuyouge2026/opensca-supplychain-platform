"""客户整体报告上下文组装：客户维度重构 P2 的呈现层合成。

设计约束（customer-dimension/design.md §3 / CON-1 / INV-3 / INV-4）：

- 技术口径经 ``composite.technical_summary`` 从每软件 findings 重构（单一实现）；
- 管理评估口径经 ``checklist.scoring.summarize``（与检测表/综合报告同源）；
- 客户技术整体等级 = N 软件取最严（取严原则的软件维度推广，policy 复用）；
- 客户综合判定 = 技术整体 × 管理结论按 ``composite.policy.composite_verdict`` 取严；
- 新增根键（与 ``rules/customer_template.map.yaml`` 绑定，CON-2）：
  ``cust``（客户概况）、``software_summary_rows``、``software_key_findings_rows``、
  ``t0.tech_card/checklist_card/composite_label/composite/composite_reasons``、
  ``tech_summary``（全软件合计）、``merged_remediation``（带 software 列）、``policy_table``；
- 管理评估章节复用 ``checklist.renderer.build_context``（14 模块表格/否决门等全部继承）；
- 未开展降级（INV-3）：管理评估未做时标注"未开展"，绝不虚构 0 分/不符合。
"""

from __future__ import annotations

from typing import Any

from opensca_scanner.core.checklist.models import (
    ChecklistItem,
    Facts,
    ItemResponse,
    Verdict,
)
from opensca_scanner.core.checklist.renderer import apply_params, build_context
from opensca_scanner.core.checklist.scoring import summarize
from opensca_scanner.core.models import Finding
from opensca_scanner.core.report.composite.context import (
    _normalize_params,
    _policy_table,
    _severity_rows,
)
from opensca_scanner.core.report.composite.policy import (
    LABELS,
    TECH_RANK,
    composite_verdict,
    load_policy,
)
from opensca_scanner.core.report.composite.technical_summary import build_technical_summary


def _strictest_level(labels: list[str]) -> str:
    """软件等级标签 → 取最严（取严原则的软件维度推广）；空列表回退无风险。"""
    best = 0
    for label in labels:
        key = label.strip()
        for rank, text in LABELS.items():
            if text == key:
                best = max(best, rank)
    return LABELS.get(best, "无风险")


def _label_to_key(label: str) -> str:
    """等级中文标签 → composite_verdict 的 technical_level 键；未知标签回退 none。"""
    mapping = {"无风险": "none", "低风险": "low", "中风险": "medium",
               "高风险": "high", "极危": "critical"}
    return mapping.get(str(label).strip(), "none")


def _priority_of_base(base: float) -> str:
    if base >= 85:
        return "P0"
    if base >= 65:
        return "P1"
    if base >= 40:
        return "P2"
    return "P3"


def build_customer_context(
    *,
    customer: dict[str, Any],
    softwares: list[dict[str, Any]],
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
    facts: Facts,
    params: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    blocks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """组装客户整体报告渲染上下文。

    Args:
        customer: 客户元数据（name/code/contact/industry/description）。
        softwares: 每软件 ``{"projectId", "name", "findings": [Finding|dict]}``；
            findings 为原始发现行（评分由 technical_summary 按 core/scoring 重构）。
        items/responses/facts: 客户级管理评估的条款/应答/聚合事实。
        params: 封面元数据（英文短键或中文参数名，单一来源）。
        policy: 综合判定策略；缺省读包内 ``rules/composite_policy.yaml``（客户维度复用同一口径）。
        blocks: 兜底章节数据，最后合并。

    Returns:
        可交给 :class:`CustomerReportDocxRenderer` 的上下文。
    """
    policy_cfg = policy if policy is not None else load_policy()
    checklist_items = list(items or [])
    checklist_responses = dict(responses or {})

    # 1) 管理评估部分：复用 checklist 链路（CON-1）；未开展时占位（INV-3）
    summary = None
    if checklist_items:
        summary = summarize(checklist_items, checklist_responses, facts)
        context = build_context(report={}, items=checklist_items,
                                responses=checklist_responses, summary=summary,
                                facts=facts, blocks=blocks)
    else:
        empty_summary = summarize([], {}, facts)
        context = build_context(report={}, items=[], responses={}, summary=empty_summary,
                                facts=facts, blocks=blocks)

    # 2) 每软件技术摘要（口径经 core/scoring，单一实现）
    software_rows: list[dict[str, Any]] = []
    key_findings_rows: list[dict[str, Any]] = []
    merged_recommendations: list[dict[str, Any]] = []
    labels: list[str] = []
    totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "components": 0,
              "findings": 0}
    for sw in softwares:
        name = str(sw.get("name") or f"软件-{sw.get('projectId', '?')}")
        findings = [f if isinstance(f, Finding) else Finding(**f)
                    for f in (sw.get("findings") or [])]
        tech = build_technical_summary(findings)
        labels.append(tech["overall_label"])
        sc = tech["severity_counts"]
        for key in totals:
            if key == "components":
                totals[key] += int(tech.get("total_components") or 0)
            elif key == "findings":
                totals[key] += len(findings)
            else:
                totals[key] += int(sc.get(key, 0))
        software_rows.append({
            "software": name,
            "overall_score": tech["overall_score"],
            "overall_label": tech["overall_label"],
            "critical": int(sc.get("critical", 0)),
            "high": int(sc.get("high", 0)),
            "medium": int(sc.get("medium", 0)),
            "low": int(sc.get("low", 0)),
            "components": int(tech.get("total_components") or 0),
        })
        for rec in tech.get("recommendations") or []:
            merged_recommendations.append({
                "priority": rec["priority"],
                "source": "技术检测",
                "software": name,
                "component": rec["component"],
                "issue": rec["issue"],
                "suggestion": rec["suggestion"],
            })
        for f in findings:
            key_findings_rows.append({
                "software": name,
                "severity": str(f.severity).upper(),
                "rule_id": f.rule_id,
                "component": f.component_name or "—",
                "issue": f.description,
            })

    # 3) 客户级综合判定：技术整体 = 软件取最严；与管理结论取严（复用 policy）
    strictest = _strictest_level(labels)
    tech_key = _label_to_key(strictest)
    verdict = composite_verdict(tech_key, summary, policy_cfg)

    # 4) 双结论卡（INV-4 方向标注）
    context["t0"].update({
        "tech_card": (f"客户技术整体等级 {strictest}"
                      "（取客户下全部软件中最严者，0-100 越高越危险）"),
        "checklist_card": _checklist_card(summary),
        "composite_label": verdict.label,
        "composite": {
            "level": verdict.level,
            "label": verdict.label,
            "technical_label": verdict.technical_label,
            "checklist_label": verdict.checklist_label,
            "reasons": [{"reason": r} for r in verdict.reasons],
        },
        "composite_reasons": [{"reason": r} for r in verdict.reasons],
    })

    # 5) 新增根键（CON-2：键名与 customer_template.map.yaml 一一对应）
    context["cust"] = {
        "name": customer.get("name", ""),
        "code": customer.get("code", ""),
        "industry": customer.get("industry", ""),
        "contact": customer.get("contact", ""),
        "description": customer.get("description", ""),
        # 网络安全检查所需被评估单位信息（V22 客户档案扩展，Java rowMapper 输出驼峰键）
        "credit_code": customer.get("creditCode", ""),
        "org_type": customer.get("orgType", ""),
        "contact_phone": customer.get("contactPhone", ""),
        "contact_email": customer.get("contactEmail", ""),
        "address": customer.get("address", ""),
        "security_level": customer.get("securityLevel", ""),
        "software_count": len(softwares),
    }
    context["software_summary_rows"] = software_rows
    context["software_key_findings_rows"] = key_findings_rows[:200]
    # 继承自 composite 模板的技术章节键：全软件合并口径（客户级视图）
    merged_components: list[dict[str, Any]] = []
    for sw in softwares:
        findings = [f if isinstance(f, Finding) else Finding(**f)
                    for f in (sw.get("findings") or [])]
        tech = build_technical_summary(findings)
        for comp in tech.get("components", []):
            merged_components.append({**comp, "name": f"[{sw.get('name')}] {comp['name']}"})
    context["tech_components"] = merged_components[:100]
    context["tech_recommendations"] = merged_recommendations
    context["evidence_links"] = []
    context["tech_summary"] = {
        "overall_label": strictest,
        "total_components": totals["components"],
        "total_findings": totals["findings"],
        "severity_rows": _severity_rows({k: totals[k] for k in
                                         ("critical", "high", "medium", "low", "none")}),
    }
    context["merged_remediation"] = _merge_remediation(merged_recommendations,
                                                       checklist_items, checklist_responses)
    context["policy_table"] = _policy_table(policy_cfg)

    context = apply_params(context, _normalize_params(params))
    if not context.get("report"):
        context["report"] = {k: "" for k in
                             __import__("opensca_scanner.core.checklist.renderer",
                                        fromlist=["DEFAULT_PARAMS"]).DEFAULT_PARAMS}
    if blocks:
        for key, value in blocks.items():
            if isinstance(value, dict) and isinstance(context.get(key), dict):
                context[key].update(value)
            else:
                context[key] = value
    return context


def _checklist_card(summary: Any | None) -> str:
    if summary is None:
        return "检测表符合率 —（0-100，越高越好）——未开展（管理评估未进行，不计分）"
    overall = summary.overall
    rate = overall.rate
    rate_text = f"{rate:g}%" if rate is not None else "—"
    grade = {"优秀": "优", "合格": "合格", "不合格": "不合格"}.get(
        summary.grade.value, "未出等级")
    return (f"管理评估符合率 {rate_text}（0-100，越高越好）——{grade}"
            f"；覆盖率 {summary.coverage:.0%}（已判定 {overall.judged}/{overall.total} 项）")


def _merge_remediation(tech_rows: list[dict[str, Any]],
                       items: list[ChecklistItem],
                       responses: dict[str, ItemResponse]) -> list[dict[str, Any]]:
    """跨软件整改合并：技术 P0-P3（带 software 列）+ 管理不符合/部分符合。"""
    order = ["P0", "P1", "P2", "P3"]
    rows = list(tech_rows)
    item_by_id = {i.item_id: i for i in items}
    for item_id, response in responses.items():
        verdict = response.manual_verdict
        if verdict not in (Verdict.NON_CONFORM, Verdict.PARTIAL):
            continue
        item = item_by_id.get(item_id)
        rows.append({
            "priority": "P1" if verdict == Verdict.NON_CONFORM else "P2",
            "source": "检测表",
            "software": "全部软件（管理项）",
            "component": item_id,
            "issue": (item.l1 if item else "") + (f" / {item.l2}" if item and item.l2 else ""),
            "suggestion": response.note or "整改不符合项并复核",
        })
    rows.sort(key=lambda r: order.index(r["priority"]))
    return rows
