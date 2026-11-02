# -*- coding: utf-8 -*-
"""客户整体报告端到端渲染测试：模板/清单绑定、strict 语义、降级、docx 产出。"""
from __future__ import annotations

import sys as _sys
from pathlib import Path

import pytest

_sys.path.insert(0, str(Path(__file__).resolve().parent))

from opensca_scanner.core.report.customer.renderer import (
    CustomerReportDocxRenderer,
    default_manifest_path,
    default_template_path,
)
from test_checklist_renderer import make_blocks



def test_renderer_binds_customer_assets():
    """渲染器默认绑定 customer 模板与清单。"""
    r = CustomerReportDocxRenderer()
    assert r.template_path.name == "customer_template.docx"
    assert r.manifest["template"] == "customer_template.docx"
    assert not r.manifest_problems, f"清单自检失败: {r.manifest_problems}"


@pytest.fixture()
def customer_context_factory():
    """构造合法客户上下文（软件 findings + 客户级管理评估 + blocks）。"""
    from opensca_scanner.core.checklist import (
        ChecklistItem,
        Facts,
        ItemResponse,
        Verdict,
        resolve_response,
    )
    from opensca_scanner.core.models import Finding
    from opensca_scanner.core.report.customer.context import build_customer_context
    from test_checklist_renderer import make_blocks

    tech_findings = [
        {"rule_id": "VULN_001", "rule_name": "已知漏洞", "category": "vulnerability",
         "severity": "critical", "description": "CVE-2023-1234", "component_name": "axios@0.18.0"},
        {"rule_id": "SECRET_001", "rule_name": "凭据泄漏", "category": "secret",
         "severity": "high", "description": "hardcoded key", "component_name": "src/config.py"},
    ]
    facts = Facts(components_total=300, components_with_vulns=20,
                  findings_by_severity={"critical": 2, "high": 5})
    items = [
        ChecklistItem(item_id="A1-1", section="安全管理", l1="供应链安全制度",
                      content="条款 A1-1", key_item=True, module="A1"),
        ChecklistItem(item_id="C2-1", section="技术防护", l1="使用第三方组件安全情况",
                      content="条款 C2-1", module="C2", auto_rule="R1"),
    ]
    responses = {
        "A1-1": resolve_response(ItemResponse(item_id="A1-1", manual_verdict=Verdict.CONFORM,
                                              actor="测试员")),
        "C2-1": resolve_response(ItemResponse(item_id="C2-1", manual_verdict=Verdict.NON_CONFORM,
                                              note="存在未审核组件", actor="测试员")),
    }
    customer = {"name": "某航空公司", "code": "CUST-2026-001", "industry": "民航",
                "contact": "张工", "description": ""}
    softwares = [
        {"projectId": 61, "name": "订座系统", "findings": tech_findings},
        {"projectId": 62, "name": "官网门户", "findings": [
            dict(tech_findings[0], severity="medium")]},
    ]

    def _build(**overrides):
        return build_customer_context(
            customer=customer,
            softwares=overrides.get("softwares", softwares),
            items=items,
            responses=responses,
            facts=facts,
            params={"no": "CSR-2026-001", "class": "受控"},
            blocks=make_blocks(),
        )

    return _build


def test_render_produces_docx(customer_context_factory, tmp_path):
    """合法上下文 → 可打开 docx（PK 头）。"""
    out = CustomerReportDocxRenderer().render(customer_context_factory(),
                                              tmp_path / "r.docx",
                                              params={"no": "CSR-2026-001"})
    assert Path(out).exists()
    assert Path(out).read_bytes()[:2] == b"PK"


def test_strict_rejects_incomplete_context(customer_context_factory, tmp_path):
    """缺根键 + strict → 拒绝产出（INV-5）。"""
    ctx = customer_context_factory()
    ctx.pop("software_summary_rows")
    with pytest.raises(ValueError, match="software_summary_rows"):
        CustomerReportDocxRenderer().render(ctx, tmp_path / "bad.docx", strict=True)
    assert not (tmp_path / "bad.docx").exists()


def test_renders_without_checklist(customer_context_factory, tmp_path):
    """管理评估未开展 → 降级可渲染（INV-3）。"""
    from opensca_scanner.core.checklist.models import Facts
    from opensca_scanner.core.report.customer.context import build_customer_context

    ctx = build_customer_context(
        customer={"name": "客户A", "code": "C1", "industry": "", "contact": "", "description": ""},
        softwares=[{"projectId": 1, "name": "软件A",
                    "findings": [{"rule_id": "VULN_001", "rule_name": "已知漏洞",
                                  "category": "vulnerability", "severity": "high",
                                  "description": "CVE", "component_name": "a@1.0"}]}],
        items=[], responses={}, facts=Facts(),
        params={"no": "CSR-X"}, blocks=make_blocks())
    out = CustomerReportDocxRenderer().render(ctx, tmp_path / "r2.docx", strict=True)
    assert Path(out).read_bytes()[:2] == b"PK"
