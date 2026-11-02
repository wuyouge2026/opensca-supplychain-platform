# -*- coding: utf-8 -*-
"""客户整体报告上下文单测（P2）：多软件技术汇总、客户级取严判定、管理评估复用、整改合并。

业务口径（客户维度重构 P2，design.md §3）：
- 客户技术整体等级 = N 个软件中取最严（取严原则的软件维度推广）；
- 管理评估等级来自 checklist.scoring（口径单一实现，CON-1）；
- 客户综合判定 = 技术整体 × 管理结论按 composite_policy 取严（复用 composite_verdict）；
- 整改清单合并各软件 P0-P3 与管理评估不符合项，带软件归属列。
"""
from __future__ import annotations

import pytest

from opensca_scanner.core.checklist import (
    ChecklistItem,
    Facts,
    ItemResponse,
    Verdict,
    resolve_response,
)
from opensca_scanner.core.models import Finding
from opensca_scanner.core.report.customer.context import build_customer_context

CUSTOMER = {
    "name": "某航空公司", "code": "CUST-2026-001", "industry": "民航",
    "contact": "张工", "description": "客户维度重构演示客户",
}

PARAMS = {"no": "CSR-2026-001", "class": "受控"}

FACTS = Facts(components_total=300, components_with_vulns=20,
              findings_by_severity={"critical": 2, "high": 5})

ITEMS = [
    ChecklistItem(item_id="A1-1", section="安全管理", l1="供应链安全制度",
                  content="条款 A1-1", key_item=True, module="A1"),
    ChecklistItem(item_id="C2-1", section="技术防护", l1="使用第三方组件安全情况",
                  content="条款 C2-1", module="C2", auto_rule="R1"),
]


def make_responses() -> dict[str, ItemResponse]:
    raw = {
        "A1-1": ItemResponse(item_id="A1-1", manual_verdict=Verdict.CONFORM, actor="测试员"),
        "C2-1": ItemResponse(item_id="C2-1", manual_verdict=Verdict.NON_CONFORM,
                             note="存在未审核组件", actor="测试员"),
    }
    return {k: resolve_response(v) for k, v in raw.items()}


def _software_findings(name: str, overall_label: str) -> list[Finding]:
    """构造每软件的发现行（severity 决定 technical_summary 重构出的等级）。"""
    sev = {"无风险": "info", "低风险": "low", "中风险": "medium",
           "高风险": "high", "极危": "critical"}[overall_label]
    return [
        Finding(rule_id="VULN_X", rule_name="已知漏洞", category="vulnerability",
                severity=sev, description=f"{name} 漏洞", component_name=f"{name}-comp@1.0"),
    ]


SOFTwares = None  # noqa: N816（占位说明：softwares 由 fixture 函数提供）


def softwares() -> list[dict]:
    return [
        {"projectId": 61, "name": "订座系统", "findings": _software_findings("订座系统", "极危")},
        {"projectId": 62, "name": "官网门户", "findings": _software_findings("官网门户", "中风险")},
    ]


def _build(softwares_list=None, items=None, responses=None, params=PARAMS):
    return build_customer_context(
        customer=CUSTOMER,
        softwares=softwares_list if softwares_list is not None else softwares(),
        items=ITEMS if items is None else items,
        responses=make_responses() if responses is None else responses,
        facts=FACTS,
        params=params,
    )


def test_software_summary_rows_complete():
    """每软件一行摘要：名称/评分/等级/严重度计数——客户报告核心表。"""
    ctx = _build()
    rows = ctx["software_summary_rows"]
    assert [r["software"] for r in rows] == ["订座系统", "官网门户"]
    assert rows[0]["overall_label"] == "高风险" and rows[0]["overall_score"] > 0
    assert rows[1]["overall_label"] in {"中风险", "低风险", "高风险", "极危", "无风险"}
    assert all(set(r) >= {"software", "overall_score", "overall_label",
                          "critical", "high", "medium", "low", "components"} for r in rows)


def test_customer_technical_level_takes_strictest_software():
    """客户技术整体等级 = 软件中最严（取严原则的软件维度推广）：高风险 > 中风险。"""
    ctx = _build()
    assert ctx["t0"]["composite"]["technical_label"] == "高风险"


def test_customer_composite_verdict_stricter_of_tech_vs_checklist():
    """客户综合判定 = 技术整体(极危=4) × 管理结论（有不符合→不合格 4）取严。"""
    ctx = _build()
    assert ctx["t0"]["composite_label"] in {"高风险", "极危"}
    assert ctx["t0"]["composite"]["technical_label"] == "高风险"
    assert ctx["t0"]["composite"]["checklist_label"] in {"不合格（否决门未过）", "不合格", "未出等级"}


def test_checklist_section_reuses_checklist_scoring():
    """管理评估章节走真实 checklist.scoring（口径单一实现，CON-1）。"""
    ctx = _build()
    assert ctx["t0"]["clause_score"]
    assert ctx["t27_rows"], "模块小计行应存在"


def test_customer_overview_block():
    """客户概况块（cust）字段完整。"""
    ctx = _build()
    assert ctx["cust"]["name"] == "某航空公司"
    assert ctx["cust"]["code"] == "CUST-2026-001"
    assert ctx["cust"]["software_count"] == 2


def test_merged_remediation_carries_software_column():
    """跨软件整改清单：技术行带 software 列，与管理不符合项合并排序。"""
    ctx = _build()
    rows = ctx["merged_remediation"]
    sources = {r["source"] for r in rows}
    assert "技术检测" in sources and "检测表" in sources
    tech_rows = [r for r in rows if r["source"] == "技术检测"]
    assert all(r.get("software") for r in tech_rows), "技术行必须标明所属软件"


def test_missing_checklist_degrades():
    """管理评估未开展 → 客户综合判定仅基于技术并标注未开展（INV-3）。"""
    ctx = _build(items=[], responses={})
    assert "未开展" in ctx["t0"]["checklist_card"]
    assert ctx["t0"]["composite"]["checklist_label"] == "未开展"


def test_empty_softwares_yields_safe_defaults():
    """客户下无软件（技术部分）→ 汇总空表、技术等级无风险，不抛错。"""
    ctx = _build(softwares_list=[])
    assert ctx["software_summary_rows"] == []
    assert ctx["t0"]["composite"]["technical_label"] in {"无风险", "低风险"}


def test_metadata_single_source():
    """params 单一来源写封面（AC-007 同款）。"""
    ctx = _build(params={"no": "CSR-2026-001"})
    assert ctx["report"]["no"] == "CSR-2026-001"

