"""综合渲染上下文组装：技术检测 × 检测表评估 → docxtpl 上下文。

设计约束（plan.md 任务 3 / CON-1 / CON-2 / INV-3 / INV-4）：

- 检测表部分严格走既有链路 ``resolve_response → summarize → build_context``，
  本模块不重算任何检测表口径；技术部分只透传 spring 组装好的摘要，不重算技术评分。
- 新增根键（与 ``rules/composite_template.map.yaml`` 绑定目标一一对应，CON-2）：
  ``t0.tech_card`` / ``t0.checklist_card`` / ``t0.composite_label`` / ``t0.composite_reasons`` /
  ``t0.composite``（结构化判定）、``tech_summary``、``tech_components``、
  ``tech_recommendations``、``evidence_links``、``merged_remediation``、``policy_table``。
- 检测表未开展（items 为空）时按 AC-006 降级：结论卡标注"未开展"，
  综合判定仅基于技术分——绝不虚构 0 分或"不符合"（INV-3）。
- ``blocks`` 语义与 checklist 相同：最后合并，可覆盖任何键。
"""

from __future__ import annotations

from typing import Any

from opensca_scanner.core.checklist.models import (
    ChecklistItem,
    Facts,
    ItemResponse,
    Verdict,
)
from opensca_scanner.core.checklist.renderer import DEFAULT_PARAMS, apply_params, build_context
from opensca_scanner.core.checklist.scoring import MODULE_NAME, summarize
from opensca_scanner.core.models import Finding
from opensca_scanner.core.report.composite.crosswalk import build_evidence_links, load_crosswalk
from opensca_scanner.core.report.composite.policy import (
    LABELS,
    CompositeVerdict,
    composite_verdict,
    load_policy,
)

#: 英文短键 → apply_params 期望的中文参数名（调用方两者皆可，AC-007 单一来源不变）
_PARAM_KEY_ALIASES: dict[str, str] = {
    "no": "报告编号", "target": "评估对象", "owner": "评估主体", "assessor": "评估方",
    "class": "报告密级", "version": "版本", "date": "评估日期",
}

#: 技术等级中文标签 → composite_verdict 的 technical_level 键（fail-closed 反查）
_LABEL_TO_LEVEL: dict[str, str] = {
    "无风险": "none", "低风险": "low", "中风险": "medium", "高风险": "high", "极危": "critical",
}

#: 雷达维度键 → 报告维度中文名（与《6.供应链风险评估报告的整体架构》六维一致）
_RADAR_DIM_CN: dict[str, str] = {
    "malicious": "恶意依赖",
    "vulnerability": "漏洞风险",
    "source_risk": "来源风险",
    "version_policy": "版本策略",
    "license": "许可证合规",
    "deprecated": "废弃组件",
}

#: 严重度键 → 报告行序（极危在前）
_SEVERITY_ORDER: list[tuple[str, str]] = [
    ("critical", "极危"), ("high", "高风险"), ("medium", "中风险"),
    ("low", "低风险"), ("none", "无风险"),
]

#: 组件摘要行上限（综合报告是评估报告，全量 SBOM 走技术报告附录；防版式爆炸）
MAX_COMPONENT_ROWS = 100

#: 检测表不符合项的整改优先级（部分符合次之）；与技术 P0-P3 同列排序
_PRIORITY_OF_NON_CONFORM = "P1"
_PRIORITY_OF_PARTIAL = "P2"
_PRIORITY_ORDER = ["P0", "P1", "P2", "P3"]


def _technical_level_from_label(label: str) -> str:
    """把技术报告的等级标签反查为策略键；非法标签 fail-closed。"""
    key = _LABEL_TO_LEVEL.get(str(label).strip())
    if key is None:
        raise ValueError(
            f"technical.overall_label 非法: {label!r}（允许值：{sorted(_LABEL_TO_LEVEL)}）")
    return key


def _technical_card(technical: dict[str, Any]) -> str:
    """技术结论卡文案（INV-4：必须带方向标注）。"""
    score = technical.get("overall_score")
    label = technical.get("overall_label") or "—"
    score_text = f"{score:g}" if isinstance(score, (int, float)) else "—"
    return f"技术检测综合评分 {score_text}（0-100，越高越危险）——{label}"


def _checklist_card(summary: Any | None) -> str:
    """检测表结论卡文案（None=未开展；INV-3：不虚构分数）。"""
    if summary is None:
        return "检测表符合率 —（0-100，越高越好）——未开展（检测表评估未进行，不计分）"
    overall = summary.overall
    rate = overall.rate
    rate_text = f"{rate:g}%" if rate is not None else "—"
    grade = {"优秀": "优", "合格": "合格", "不合格": "不合格"}.get(
        summary.grade.value, "未出等级")
    return (f"检测表符合率 {rate_text}（0-100，越高越好）——{grade}"
            f"；覆盖率 {summary.coverage:.0%}（已判定 {overall.judged}/{overall.total} 项）")


def _severity_rows(severity_counts: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key, cn in _SEVERITY_ORDER:
        value = severity_counts.get(key, 0)
        rows.append({"level": cn, "count": int(value or 0)})
    return rows


def _radar_rows(radar: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"dim": _RADAR_DIM_CN.get(k, k), "score": int(v or 0)}
            for k, v in _RADAR_DIM_CN.items()
            for v in [radar.get(k, 0)]]


def _merged_remediation(
    technical: dict[str, Any],
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
) -> list[dict[str, Any]]:
    """合并两路整改输出：技术 P0-P3 + 检测表不符合/部分符合，按优先级排序。"""
    rows: list[dict[str, Any]] = []
    for rec in technical.get("recommendations") or []:
        priority = str(rec.get("priority") or "P3")
        if priority not in _PRIORITY_ORDER:
            priority = "P3"
        rows.append({
            "priority": priority,
            "source": "技术检测",
            "component": str(rec.get("component") or "—"),
            "issue": str(rec.get("issue") or ""),
            "suggestion": str(rec.get("suggestion") or ""),
        })
    item_by_id = {i.item_id: i for i in items}
    for item_id, response in responses.items():
        verdict = response.manual_verdict
        if verdict not in (Verdict.NON_CONFORM, Verdict.PARTIAL):
            continue
        item = item_by_id.get(item_id)
        rows.append({
            "priority": (_PRIORITY_OF_NON_CONFORM if verdict == Verdict.NON_CONFORM
                         else _PRIORITY_OF_PARTIAL),
            "source": "检测表",
            "component": item_id,
            "issue": (item.l1 if item else "") + (f" / {item.l2}" if item and item.l2 else ""),
            "suggestion": response.note or "整改不符合项并复核",
        })
    rows.sort(key=lambda r: _PRIORITY_ORDER.index(r["priority"]))
    return rows


def _policy_table(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """把综合判定策略平铺为可解释表格（附录展示，AC-005）。"""
    rows = [
        {"item": "综合规则", "value": "取严原则：综合等级 = 技术等级与检测表结论中较严的一方"},
    ]
    rank_cn = {"excellent": "优", "qualified": "合格",
               "unqualified": "不合格", "no_grade": "未出等级"}
    for key, value in policy.get("ranks", {}).items():
        rows.append({"item": f"检测表「{rank_cn.get(key, key)}」映射",
                     "value": f"{LABELS.get(int(value), value)}（序数 {value}）"})
    floor_cn = {"no_grade_floor": "检测表未出等级", "gate_failed_floor": "否决门未过",
                "no_assessment_floor": "检测表未开展"}
    for key, cn in floor_cn.items():
        if key in policy:
            value = int(policy[key])
            rows.append({"item": f"{cn}时的综合下限",
                         "value": f"{LABELS.get(value, value)}（序数 {value}）"})
    if "coverage_min" in policy:
        rows.append({"item": "检测表覆盖率门槛",
                     "value": f"{float(policy['coverage_min']):.0%}（低于则不予评级，口径在检测表计分引擎）"})
    return rows


def _empty_checklist_placeholder() -> tuple[list[ChecklistItem], dict[str, ItemResponse], None]:
    return [], {}, None


def _normalize_params(params: dict[str, Any] | None) -> dict[str, Any] | None:
    """英文短键归一化为中文参数名；其余键（如 签署栏）原样保留。"""
    if not params:
        return params
    normalized: dict[str, Any] = {}
    for key, value in params.items():
        if value in (None, ""):
            continue
        normalized[_PARAM_KEY_ALIASES.get(str(key), str(key))] = value
    return normalized or None


def build_composite_context(
    *,
    technical: dict[str, Any],
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
    facts: Facts,
    params: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    crosswalk: dict[str, Any] | None = None,
    blocks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """组装综合报告渲染上下文。

    Args:
        technical: 技术检测摘要（spring 侧组装，字段契约见
            ``service/routers/internal_composite.py``）。必填键：
            ``overall_score`` / ``overall_label`` / ``severity_counts`` / ``radar`` /
            ``total_components``；可选 ``components`` / ``recommendations`` / ``findings``。
        items: 检测表条款；空列表表示检测表评估未开展（AC-006 降级路径）。
        responses: 已消解的应答（``item_id → ItemResponse``，含生效判定）。
        facts: 技术事实快照（``ChecklistFactAssembler`` 产物）。
        params: 报告元数据（编号/密级/日期等），单一来源写入 ``report`` 封面（AC-007）。
        policy: 综合判定策略；缺省读包内 ``rules/composite_policy.yaml``。
        crosswalk: 交叉印证映射；缺省读包内 ``rules/composite_crosswalk.yaml``。
        blocks: 其余章节数据，最后合并、可覆盖任何键（与 checklist 语义一致）。

    Returns:
        可直接交给 :class:`CompositeDocxRenderer` 的上下文。

    Raises:
        ValueError: ``technical.overall_label`` 非法（fail-closed）。
    """
    level_key = _technical_level_from_label(technical.get("overall_label", ""))
    policy_cfg = policy if policy is not None else load_policy()
    crosswalk_cfg = crosswalk if crosswalk is not None else load_crosswalk()

    # 1) 检测表部分：走既有链路（CON-1）；未开展时占位（INV-3）
    checklist_items: list[ChecklistItem] = list(items or [])
    checklist_responses: dict[str, ItemResponse] = dict(responses or {})
    if checklist_items:
        summary = summarize(checklist_items, checklist_responses, facts)
        context = build_context(report={}, items=checklist_items,
                                responses=checklist_responses, summary=summary,
                                facts=facts, blocks=blocks)
    else:
        # 未开展：build_context 需要一个空 summary 作版式占位；综合判定仍用 None（INV-3）
        summary = None
        empty_summary = summarize([], {}, facts)
        context = build_context(report={}, items=[], responses={}, summary=empty_summary,
                                facts=facts, blocks=blocks)

    # 2) 综合判定（取严，含降级原因）
    verdict: CompositeVerdict = composite_verdict(level_key, summary, policy_cfg)

    # 3) 新增根键（CON-2：键名与 composite 映射清单一一对应）
    findings = technical.get("findings") or []
    tech_components = list(technical.get("components") or [])[:MAX_COMPONENT_ROWS]
    context["t0"].update({
        "tech_card": _technical_card(technical),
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
    context["tech_summary"] = {
        "overall_score": (f"{technical.get('overall_score'):g}"
                          if isinstance(technical.get("overall_score"), (int, float)) else "—"),
        "overall_label": technical.get("overall_label") or "—",
        "total_components": int(technical.get("total_components") or 0),
        "severity_rows": _severity_rows(technical.get("severity_counts") or {}),
        "radar_rows": _radar_rows(technical.get("radar") or {}),
    }
    context["tech_components"] = tech_components
    context["tech_recommendations"] = [
        {"priority": str(r.get("priority") or "P3"),
         "component": str(r.get("component") or "—"),
         "issue": str(r.get("issue") or ""),
         "suggestion": str(r.get("suggestion") or "")}
        for r in technical.get("recommendations") or []
    ]
    context["evidence_links"] = [
        {"module": link.module,
         "module_name": MODULE_NAME.get(link.module, link.module),
         "evidence_kind": link.evidence_kind,
         "evidence_kind_cn": "技术证据（自动）" if link.evidence_kind == "technical" else "人工评估证据",
         "count": link.count,
         "samples": "、".join(link.sample_components) or "—",
         "note": link.note}
        for link in build_evidence_links(
            [Finding(**f) if isinstance(f, dict) else f for f in findings], crosswalk_cfg)
    ]
    context["merged_remediation"] = _merged_remediation(technical, checklist_items,
                                                        checklist_responses)
    context["policy_table"] = _policy_table(policy_cfg)

    # 4) 元数据单一来源（AC-007）：复用 checklist.apply_params，DEFAULT_PARAMS 兜底
    context = apply_params(context, _normalize_params(params))
    if not context.get("report"):
        context["report"] = {k: "" for k in DEFAULT_PARAMS}

    # 5) composite 层 blocks 最后合并（可覆盖任何键，与 checklist 语义一致）
    if blocks:
        for key, value in blocks.items():
            if isinstance(value, dict) and isinstance(context.get(key), dict):
                context[key].update(value)
            else:
                context[key] = value
    return context
