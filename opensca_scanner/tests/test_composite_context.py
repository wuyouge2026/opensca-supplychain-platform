# -*- coding: utf-8 -*-
"""综合渲染上下文单测：双结论卡方向标注、降级呈现、元数据单一来源、整改合并、交叉印证行。

对应计划任务 3。守护不变量：INV-3（未评估不得呈现为不符合/0 分）、INV-4（方向标注）。
键名与 ``rules/composite_template.map.yaml`` 绑定目标一一对应（CON-2）。
"""
from __future__ import annotations

import pytest

from opensca_scanner.core.checklist import (
    ChecklistItem,
    Facts,
    ItemResponse,
    Verdict,
    resolve_response,
    summarize,
)
from opensca_scanner.core.report.composite.context import build_composite_context

#: spring 透传的技术摘要（字段契约见 service/routers/internal_composite.py docstring）
TECH = {
    "overall_score": 67.0,
    "overall_label": "高风险",
    "severity_counts": {"critical": 1, "high": 3, "medium": 8, "low": 2, "none": 142},
    "radar": {"malicious": 95, "vulnerability": 70, "source_risk": 48,
              "version_policy": 42, "license": 0, "deprecated": 35},
    "total_components": 156,
    "components": [
        {"name": "event-stream", "version": "3.3.4", "license": "MIT",
         "risk_score": 95.0, "severity_cn": "极危", "findings_count": 1},
        {"name": "axios", "version": "0.18.0", "license": "MIT",
         "risk_score": 70.0, "severity_cn": "高风险", "findings_count": 1},
    ],
    "recommendations": [
        {"priority": "P0", "component": "event-stream@3.3.4", "issue": "恶意包",
         "suggestion": "立即移除"},
    ],
}

FACTS = Facts(components_total=156, components_with_vulns=12,
              findings_by_severity={"critical": 1, "high": 3})


def make_items() -> list[ChecklistItem]:
    return [
        ChecklistItem(item_id="A1-1", section="安全管理", l1="供应链安全制度",
                      content="条款 A1-1", key_item=True, module="A1"),
        ChecklistItem(item_id="C2-1", section="技术防护", l1="使用第三方组件安全情况",
                      content="条款 C2-1", module="C2", auto_rule="R1"),
        ChecklistItem(item_id="C2-2", section="技术防护", l1="组件清单管理",
                      content="条款 C2-2", module="C2"),
    ]


def make_responses() -> dict[str, ItemResponse]:
    raw = {
        "A1-1": ItemResponse(item_id="A1-1", manual_verdict=Verdict.CONFORM, actor="测试员"),
        "C2-1": ItemResponse(item_id="C2-1", manual_verdict=Verdict.NON_CONFORM,
                             note="存在未审核组件", actor="测试员"),
        # C2-2 留空：未评估（INV-3 不得折算为不符合或 0 分）
    }
    return {k: resolve_response(v) for k, v in raw.items()}


def _build(technical=TECH, items=None, responses=None, params=None, facts=FACTS):
    return build_composite_context(
        technical=technical,
        items=make_items() if items is None else items,
        responses=make_responses() if responses is None else responses,
        facts=facts,
        params=params,
    )


def test_dual_score_cards_carry_direction_labels():
    """双结论卡必须各自带方向标注（INV-4）。"""
    ctx = _build()
    assert "越高越危险" in ctx["t0"]["tech_card"]
    assert "越高越好" in ctx["t0"]["checklist_card"]
    assert "67" in ctx["t0"]["tech_card"]
    assert ctx["t0"]["composite_label"]


def test_missing_checklist_degrades_not_fabricates():
    """检测表未开展 → 结论卡标注未开展，不得出现 0 分或"不符合"（INV-3/AC-006）。"""
    ctx = _build(items=[], responses={})
    assert "未开展" in ctx["t0"]["checklist_card"]
    assert ctx["t0"]["composite"]["checklist_label"] == "未开展"
    assert ctx["t0"]["composite"]["technical_label"] == "高风险"
    assert ctx["t0"]["composite"]["label"] == "高风险"   # no_assessment_floor=0：不抬高技术等级


def test_metadata_single_source():
    """params 是封面元数据唯一来源（AC-007）。"""
    ctx = _build(params={"no": "SSR-2026-001", "class": "保密"})
    assert ctx["report"]["no"] == "SSR-2026-001"
    assert ctx["report"]["class"] == "保密"


def test_merged_remediation_merges_both_sources():
    """整改计划合并技术 P0-P3 与检测表不符合项，按优先级排序（AC-005/AC-002）。"""
    ctx = _build()
    rows = ctx["merged_remediation"]
    assert len(rows) == 2
    sources = {r["source"] for r in rows}
    assert sources == {"技术检测", "检测表"}
    assert rows[0]["priority"] == "P0"          # 技术 P0 在前
    assert rows[0]["component"] == "event-stream@3.3.4"
    assert rows[1]["source"] == "检测表"
    assert rows[1]["component"] == "C2-1"


def test_evidence_links_rows_complete():
    """交叉印证 14 模块行完整，C2 行为 technical 且计数来自 TECH.findings 之外的事实（AC-004）。"""
    ctx = _build()
    rows = ctx["evidence_links"]
    assert len(rows) == 14
    c2 = next(r for r in rows if r["module"] == "C2")
    # C2 有技术映射但 TECH 契约未带 findings 明细 → technical 行、0 命中
    assert c2["evidence_kind"] == "technical"
    assert c2["count"] == 0
    assert any(r["evidence_kind"] == "manual" for r in rows)


def test_policy_table_explains_rule():
    """附录策略表必须解释取严规则（AC-005 可解释性）。"""
    ctx = _build()
    assert ctx["policy_table"]
    assert any("取严" in str(row) for row in ctx["policy_table"])


def test_technical_bad_label_fails_closed():
    """technical.overall_label 非法时 fail-closed，不静默降级为最低档。"""
    bad = dict(TECH, overall_label="不确定")
    with pytest.raises(ValueError):
        _build(technical=bad)


def test_checklist_summary_is_real_scoring_output():
    """检测表部分走真实 summarize 链路（resolve_response → summarize），不改口径（CON-1）。"""
    ctx = _build()
    # C2-1 不符合 → C2 模块行存在且得分低于满分；总判定已判定 2/3 项
    assert ctx["t0"]["clause_score"]
    assert "2/3" in ctx["t0"]["clause_score"]
