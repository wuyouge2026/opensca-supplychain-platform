"""综合报告的服务间内部端点：渲染口径在扫描服务，Java 只负责取数、落库与登记。

与 :mod:`opensca_scanner.service.routers.internal_checklist` 同一设计理由（CON-1）：
``core/`` 是唯一实现，Java 侧没有 docx 库，两端各写一遍必然口径漂移。

负载契约（spring ``ReportCompositeService`` 依赖本 docstring）::

    {
      "technical": {                          # 必填（与 items 至少其一）
        "overall_score": 67.0,                # 技术综合评分（0-100）
        "overall_label": "高风险",             # 等级标签：无风险/低风险/中风险/高风险/极危
        "severity_counts": {"critical": 1, "high": 3, "medium": 8, "low": 2, "none": 142},
        "radar": {"malicious": 95, "vulnerability": 70, "source_risk": 48,
                  "version_policy": 42, "license": 0, "deprecated": 35},
        "total_components": 156,
        "components": [{"name", "version", "license", "risk_score", "severity_cn",
                        "findings_count"}, ...],        # 可选，上限 100 行
        "recommendations": [{"priority", "component", "issue", "suggestion"}, ...],
        "findings": [{"rule_id", "rule_name", "category", "severity", "description",
                      "component_name"}, ...]           # 可选，交叉印证用
      },
      "items": [ {itemNo, section, l1, content, module, isKey, manualVerdict,
                  machineVerdict?, ...} ],      # 可选；缺省/空 = 检测表未开展（降级）
      "facts": {...},                           # 可选；items 非空时必填（口径同 /internal/checklist）
      "params": {报告编号/评估对象/评估主体/评估方/报告密级/版本/评估日期, 签署栏?},
      "blocks": {...},                          # 检测表章节（spring 侧装配，同 /internal/checklist/render）
      "strict": true                            # 缺省 true：校验不过 400，不产半成品（INV-5）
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
from opensca_scanner.core.models import Finding
from opensca_scanner.core.report.composite.context import build_composite_context
from opensca_scanner.core.report.composite.technical_summary import build_technical_summary
from opensca_scanner.core.report.composite.renderer import CompositeDocxRenderer
from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.routers.internal_checklist import _engine_inputs

logger = logging.getLogger(__name__)

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

router = APIRouter(
    prefix="/internal/report",
    tags=["internal-composite"],
    # 内部接口统一要求服务间凭据（fail-closed），与 internal_checklist/internal_graph 一致
    dependencies=[Depends(require_internal_token)],
)


def _optional_engine_inputs(payload: dict[str, Any]):
    """条款/应答可缺省（检测表未开展时降级）；有则走与 /internal/checklist 同一行解析（CON-1）。"""
    if not payload.get("items"):
        return [], {}
    return _engine_inputs(payload)


def _optional_facts(payload: dict[str, Any]) -> Facts:
    """事实快照可缺省（未开展时不虚构 0：空 Facts 全 None/0 默认由引擎口径处理）。"""
    raw = payload.get("facts")
    if not isinstance(raw, dict):
        return Facts()
    try:
        return facts_from_dict(raw)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"facts 无法解析：{exc}") from exc


def composite_report(payload: dict[str, Any]) -> Response:
    """渲染《软件供应链安全风险评估报告（综合）》docx。

    Args:
        payload: 见模块 docstring 的负载契约。

    Returns:
        docx 字节流；``X-Report-Validation-Warnings`` 为校验告警条数。

    Raises:
        HTTPException: 400（technical/overall_label 非法、strict 校验未通过等，
            均不产出半成品报告）。
    """
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="负载必须是 JSON 对象")

    technical = payload.get("technical")
    findings_raw = payload.get("findings")
    has_items = bool(payload.get("items"))
    if technical is None and findings_raw is None and not has_items:
        raise HTTPException(
            status_code=400,
            detail="缺少 technical（技术检测摘要）/ findings（技术发现行），且缺少 items（检测表条款）：至少提供其一",
        )
    if technical is not None and not isinstance(technical, dict):
        raise HTTPException(status_code=400, detail="technical 必须是对象")
    if technical is None:
        if not isinstance(findings_raw, list):
            raise HTTPException(status_code=400, detail="findings 必须是数组")
        try:
            findings = [f if isinstance(f, Finding) else Finding(**f) for f in findings_raw]
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"findings 行无法解析：{exc}") from exc
        # 评分口径经 core/scoring 单一实现重构（CON-1）；spring 不重算任何分数
        technical = build_technical_summary(findings)

    items, responses = _optional_engine_inputs(payload)
    facts = _optional_facts(payload)
    params = payload.get("params") if isinstance(payload.get("params"), dict) else None
    blocks = payload.get("blocks") if isinstance(payload.get("blocks"), dict) else None
    strict = bool(payload.get("strict", True))

    try:
        context = build_composite_context(
            technical=technical or {},
            items=items,
            responses=responses,
            facts=facts,
            params=params,
            blocks=blocks,
        )
    except ValueError as exc:
        # overall_label 非法等口径错误 → 400（fail-closed，不静默降级）
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    renderer = CompositeDocxRenderer()
    warnings = renderer.validate(context, strict=False)
    try:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "composite.docx"
            renderer.render(context, target, params=params, strict=strict)
            content = target.read_bytes()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"综合报告渲染未通过：{exc}") from exc

    logger.info("综合报告渲染完成：%d 条款，%d 字节，告警 %d 条",
                len(items), len(content), len(warnings))
    return Response(
        content=content,
        media_type=DOCX_MIME,
        headers={"X-Report-Validation-Warnings": str(len(warnings))},
    )


router.post("/composite")(composite_report)
