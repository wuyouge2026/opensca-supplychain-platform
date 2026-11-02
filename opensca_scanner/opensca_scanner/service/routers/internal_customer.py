"""客户整体报告的服务间内部端点（客户维度重构 P2）。

口径与渲染都在扫描服务（CON-1 延续）：Java（CustomerReportService）只做
取数、编排、落对象存储与登记。负载契约见 build_customer_context 与本模块 docstring。

负载::

    {
      "customer": {name, code, contact, industry, description},
      "softwares": [{"projectId", "name", "findings": [Finding 行...]}],
      "items": [...], "responses"?, "facts"?,     # 客户级管理评估（scope=CUSTOMER 作业）
      "params": {...}, "blocks": {...}, "strict"?: true
    }

响应：docx 字节流；``X-Report-Validation-Warnings`` 为校验告警条数。
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response

from opensca_scanner.core.checklist.facts_source import facts_from_dict
from opensca_scanner.core.checklist.models import Facts
from opensca_scanner.core.report.customer.context import build_customer_context
from opensca_scanner.core.report.customer.renderer import CustomerReportDocxRenderer
from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.routers.internal_checklist import _engine_inputs

logger = logging.getLogger(__name__)

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

router = APIRouter(
    prefix="/internal/report",
    tags=["internal-customer-report"],
    dependencies=[Depends(require_internal_token)],
)


def customer_report(payload: dict[str, Any]) -> Response:
    """渲染《客户供应链安全评估整体报告》docx。

    Args:
        payload: customer/softwares 必填；管理评估部分（items/facts）可缺省
            （未开展时降级为纯技术汇总并标注，INV-3）。

    Returns:
        docx 字节流；``X-Report-Validation-Warnings`` 为校验告警条数。

    Raises:
        HTTPException: 400（缺 customer/softwares、strict 校验未通过等，不产半成品）。
    """
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="负载必须是 JSON 对象")
    customer = payload.get("customer")
    softwares = payload.get("softwares")
    if not isinstance(customer, dict) or not isinstance(softwares, list):
        raise HTTPException(status_code=400, detail="缺少 customer（客户元数据）或 softwares（软件发现行）")

    has_items = bool(payload.get("items"))
    items, responses = _engine_inputs(payload) if has_items else ([], {})
    raw_facts = payload.get("facts")
    facts = facts_from_dict(raw_facts) if isinstance(raw_facts, dict) else Facts()
    params = payload.get("params") if isinstance(payload.get("params"), dict) else None
    blocks = payload.get("blocks") if isinstance(payload.get("blocks"), dict) else None
    if not blocks:
        # 无管理评估作业（或作业未装配）时：管理评估章节用「未填写」占位兑底，
        # 让纯技术汇总形态的客户报告也能产出（与 checklist 报告 fillMissingRoots 同哲学）。
        blocks = _default_blocks()
    strict = bool(payload.get("strict", True))

    try:
        context = build_customer_context(
            customer=customer,
            softwares=softwares,
            items=items,
            responses=responses,
            facts=facts,
            params=params,
            blocks=blocks,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    renderer = CustomerReportDocxRenderer()
    warnings = renderer.validate(context, strict=False)
    try:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "customer-report.docx"
            renderer.render(context, target, params=params, strict=strict)
            content = target.read_bytes()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"客户整体报告渲染未通过：{exc}") from exc

    logger.info("客户整体报告渲染完成：%d 软件，%d 条款，%d 字节，告警 %d 条",
                len(softwares), len(items), len(content), len(warnings))
    return Response(
        content=content,
        media_type=DOCX_MIME,
        headers={"X-Report-Validation-Warnings": str(len(warnings))},
    )


def _default_blocks() -> dict[str, Any]:
    """无管理评估作业时的章节占位（与 fillMissingRoots 的「未填写」语义一致）。"""
    blank = "（未填写）"
    return {
        "signers": [], "standards": [], "products": [], "methods": [],
        "t5": {k: blank for k in ("name", "version", "type", "lang", "deploy", "usage", "users", "level")},
        "t6": {k: blank for k in ("model", "toolchain", "isolation", "detection", "assetlib", "component_source")},
        "t7": {k: blank for k in ("graph", "graph_level", "graph_updated", "sbom_format", "components", "direct", "indirect")},
        "t28": {"strength": blank, "improve": blank, "weak": blank},
        "t36": {"total": "0", "risky": "0", "residual": "0", "effective": "0"},
        "t46": {"next_date": blank, "review_mode": blank, "cycle": blank},
        "cycle_tasks": [], "maturity_stages": [], "vulns": [], "risks": [],
        "risk_distribution": [], "top_risks": [], "treatments": [], "priorities": [],
        "evidence": [], "distribution": [], "revisions": [], "improve": [], "bibliography": [],
    }


router.post("/customer")(customer_report)
