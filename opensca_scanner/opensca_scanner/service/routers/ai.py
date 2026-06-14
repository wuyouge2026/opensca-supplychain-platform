"""AI 分析相关路由。"""

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from opensca_scanner.core.nlp.false_positive_detector import create_detector
from opensca_scanner.service.auth import is_auth_required, require_auth
from opensca_scanner.service.db import ScanStorage

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ai", tags=["AI 分析"])


def _get_storage() -> ScanStorage:
    from opensca_scanner.service.db import create_storage
    return create_storage()


detector = create_detector()


@router.post("/findings/{finding_id}/suggestion")
def ai_suggestion(
    finding_id: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
    storage: ScanStorage = Depends(_get_storage),
) -> dict[str, Any]:
    """对指定风险发现进行 AI 误报分析。

    返回误报概率和判定理由。
    """
    # 从存储中获取风险发现
    all_results = storage.list_scan_results()
    finding = None
    for result in all_results:
        if result.get("finding_id") == finding_id:
            finding = result
            break
        # 也检查 findings 列表
        for f in result.get("findings", []):
            if isinstance(f, dict) and f.get("id") == finding_id:
                finding = f
                break
            if isinstance(f, dict) and f.get("rule_id") == finding_id:
                finding = f
                break

    if not finding:
        raise HTTPException(status_code=404, detail=f"风险发现不存在: {finding_id}")

    # 执行 AI 分析
    suggestion = detector.predict(finding)

    return {
        "finding_id": finding_id,
        "suggestion": suggestion,
        "model_version": "rule-baseline-v1",
    }


@router.post("/findings/batch-suggest")
def ai_batch_suggest(
    finding_ids: list[str],
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
    storage: ScanStorage = Depends(_get_storage),
) -> list[dict[str, Any]]:
    """批量 AI 误报分析。"""
    all_results = storage.list_scan_results()
    findings_map: dict[str, dict] = {}
    for result in all_results:
        for f in result.get("findings", []):
            if isinstance(f, dict):
                fid = f.get("id") or f.get("rule_id", "")
                if fid:
                    findings_map[fid] = f

    results = []
    for fid in finding_ids:
        finding = findings_map.get(fid)
        if not finding:
            results.append({"finding_id": fid, "error": "not_found"})
        else:
            suggestion = detector.predict(finding)
            results.append({"finding_id": fid, "suggestion": suggestion})

    return results
