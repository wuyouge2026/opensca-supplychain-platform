"""AI 扫描能力内部端点（供 opensca-go 扫描核心调用）。

覆盖两项此前遗留的扫描期 AI 能力（Phase 3d）：
  - ``POST /api/internal/ai/malicious``：批量 AI 恶意包检测（AIMaliciousRule →
    core/nlp/detector.py，ONNX 优先、PyTorch 回退）；
  - ``POST /api/internal/ai/version-ranges``：批量漏洞版本区间抽取（正则优先，
    低置信度且启用 LLM 时回退 LLMExtractor；出口门禁 core/llm_egress 仍生效）。

为什么放 sidecar：Go 扫描核心为 stdlib-only，不内嵌 ONNX/Python NLP 运行时；
模型目录与 LLM 外发策略都由 sidecar 统一管理，Go 只消费结构化结果。
"""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/ai",
    tags=["internal-ai-scan"],
    dependencies=[Depends(require_internal_token)],
)

_DEFAULT_MODEL_ROOTS = [
    "/models",
    "/app/data/models",
    "/app/opensca_scanner/rules",
]


class MaliciousScanRequest(BaseModel):
    """AI 恶意包检测请求。"""

    components: list[dict[str, Any]] = Field(default_factory=list)
    model_path: str = Field(default="", max_length=4096)
    threshold: float = Field(default=0.8, ge=0.0, le=1.0)


class VersionRangeItem(BaseModel):
    description: str = ""


class VersionRangeRequest(BaseModel):
    """版本区间抽取请求（正则 + 可选 LLM 回退）。"""

    items: list[VersionRangeItem] = Field(default_factory=list)
    enable_llm: bool = False
    llm_api_key: str = Field(default="", max_length=4096)
    llm_endpoint: str = Field(default="", max_length=2048)


def _allowed_model_roots() -> list[str]:
    raw = (os.environ.get("OPENSCA_AI_MODEL_ROOTS") or "").strip()
    sep = os.pathsep if os.pathsep not in {",", ";"} else ";"
    normalized = raw.replace(";", ",").replace(sep, ",")
    entries = [part.strip() for part in normalized.split(",") if part.strip()]
    return entries or list(_DEFAULT_MODEL_ROOTS)


def _assert_model_path_allowed(model_path: str) -> None:
    path = (model_path or "").strip()
    if not path:
        return
    real = os.path.realpath(os.path.abspath(path))
    for root in _allowed_model_roots():
        root_real = os.path.realpath(os.path.abspath(root))
        if real == root_real or real.startswith(root_real + os.sep):
            return
    raise HTTPException(status_code=400, detail="ai_model_path 不在允许的模型目录内")


@router.post("/malicious")
def scan_malicious(payload: MaliciousScanRequest) -> dict[str, Any]:
    """批量 AI 恶意包检测：返回 Python Finding 结构列表 + 检测器状态。"""
    _assert_model_path_allowed(payload.model_path)
    try:
        from opensca_scanner.core.models import Component
        from opensca_scanner.core.rules.ai_malicious import AIMaliciousRule
    except Exception as exc:  # noqa: BLE001 - AI 依赖缺失按状态返回，不 500
        logger.warning("AI 恶意包检测依赖不可用: %s", exc)
        return {
            "findings": [],
            "detector_status": {
                "rule_id": "AI_MALICIOUS",
                "rule_name": "AI 恶意包检测",
                "kind": "ai",
                "model": payload.model_path,
                "threshold": payload.threshold,
                "state": "unavailable",
                "reason": f"AI 检测依赖不可用: {exc}",
                "hits": 0,
                "samples": [],
            },
        }

    rule = AIMaliciousRule(model_path=payload.model_path, threshold=payload.threshold)
    context: dict[str, Any] = {}
    findings: list[dict[str, Any]] = []
    fields = set(getattr(Component, "model_fields", {}).keys())
    for raw in payload.components:
        if not isinstance(raw, dict):
            continue
        data = {k: v for k, v in raw.items() if k in fields}
        try:
            component = Component(**data)
            for finding in rule.analyze(component, context):
                if hasattr(finding, "model_dump"):
                    findings.append(finding.model_dump())
                elif hasattr(finding, "dict"):
                    findings.append(finding.dict())
        except Exception as exc:  # noqa: BLE001 - 单组件失败不中断整批
            logger.warning("AI 恶意包检测单组件失败（%s）: %s", raw.get("name", ""), exc)

    detector_status = (context.get("detector_status") or {}).get("AI_MALICIOUS")
    if detector_status is None:
        detector_status = rule.status()
    logger.info(
        "AI 恶意包检测完成: components=%d findings=%d state=%s",
        len(payload.components),
        len(findings),
        detector_status.get("state") if isinstance(detector_status, dict) else "",
    )
    return {"findings": findings, "detector_status": detector_status}


def _format_ranges(ranges: list[Any]) -> str:
    parts: list[str] = []
    for item in ranges:
        if not isinstance(item, dict):
            continue
        start = str(item.get("start", "") or "").strip()
        end = str(item.get("end", "") or "").strip()
        if start or end:
            parts.append(f"{start} - {end}")
    return "; ".join(parts)


@router.post("/version-ranges")
def extract_version_ranges(payload: VersionRangeRequest) -> dict[str, Any]:
    """批量抽取受影响版本区间（正则优先；低置信度且启用 LLM 时走 LLMExtractor）。"""
    from opensca_scanner.core.nlp.version_extractor import VersionRangeExtractor

    extractor = VersionRangeExtractor()
    llm_extractor = None
    llm_error = ""
    if payload.enable_llm and payload.llm_api_key:
        try:
            from opensca_scanner.core.nlp.llm_extractor import LLMExtractor

            data_dir = os.environ.get("DATA_DIR") or "/app/data"
            cache_path = os.path.join(data_dir, "llm_cache.sqlite")
            llm_extractor = LLMExtractor(
                api_key=payload.llm_api_key,
                api_endpoint=payload.llm_endpoint,
                cache_path=cache_path,
            )
        except Exception as exc:  # noqa: BLE001 - LLM 不可用回落正则
            llm_error = str(exc)
            logger.warning("LLM 版本抽取初始化失败: %s", exc)

    results: list[dict[str, str]] = []
    try:
        for item in payload.items:
            description = (item.description or "").strip()
            affected = ""
            source = "none"
            error = ""
            if description:
                try:
                    range_info = extractor.extract(description)
                    ranges = range_info.get("affected_ranges") or []
                    if ranges:
                        affected = _format_ranges(ranges)
                        source = "regex"
                    elif (
                        llm_extractor is not None
                        and range_info.get("confidence") == "low"
                        and not range_info.get("raw_matches")
                    ):
                        llm_result = llm_extractor.extract(description)
                        if llm_result.get("affected_ranges"):
                            affected = _format_ranges(llm_result["affected_ranges"])
                            source = "llm"
                        elif llm_result.get("error"):
                            error = str(llm_result.get("error"))
                except Exception as exc:  # noqa: BLE001 - 单条失败不中断批次
                    error = str(exc)
                    logger.warning("版本区间抽取失败: %s", exc)
            entry = {"affected_version": affected, "source": source}
            if error or (not affected and llm_error):
                entry["error"] = error or f"LLM 初始化失败: {llm_error}"
            results.append(entry)
    finally:
        if llm_extractor is not None:
            try:
                llm_extractor.close()
            except Exception:  # noqa: BLE001
                pass

    llm_count = sum(1 for item in results if item.get("source") == "llm")
    regex_count = sum(1 for item in results if item.get("source") == "regex")
    logger.info(
        "版本区间抽取完成: items=%d regex=%d llm=%d",
        len(results),
        regex_count,
        llm_count,
    )
    return {"results": results}
