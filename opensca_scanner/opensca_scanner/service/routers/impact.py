"""漏洞影响范围追溯分析路由。"""

import logging
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse

from opensca_scanner.core.analysis.vulnerability_impact import (
    VulnerabilityImpactAnalyzer,
    get_impact_analyzer,
)
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/vulnerabilities", tags=["漏洞影响分析"])


def _ensure_index() -> VulnerabilityImpactAnalyzer:
    """确保索引已构建。"""
    from opensca_scanner.service.db import create_storage

    analyzer = get_impact_analyzer()
    try:
        storage = create_storage()
        scan_results = storage.list_scan_results()
        if scan_results:
            analyzer.build_index(scan_results)
    except Exception as e:
        logger.warning("构建漏洞影响索引失败: %s", e)
    return analyzer


@router.get("/{vulnerability_id}/impact")
def get_vulnerability_impact(
    vulnerability_id: str,
    format: str = "json",
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> Any:
    """查询指定漏洞影响的项目范围。

    Args:
        vulnerability_id: 漏洞 ID（CVE、CNNVD 或内部 ID）
        format: 返回格式，支持 json（默认）和 csv

    Returns:
        JSON 数组或 CSV 文本
    """
    analyzer = _ensure_index()
    records = analyzer.query(vulnerability_id)

    if not records:
        # 如果索引中无数据，返回空结果而非 404（方便前端展示）
        records = []

    summary = _build_summary(vulnerability_id, records)

    if format == "csv":
        csv_content = analyzer.export_csv(vulnerability_id)
        return PlainTextResponse(
            content=csv_content,
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="impact_{vulnerability_id}.csv"',
            },
        )

    return {
        "vulnerability_id": vulnerability_id,
        "summary": summary,
        "records": records,
        "total": len(records),
    }


@router.get("/{vulnerability_id}/impact/projects")
def get_impacted_projects(
    vulnerability_id: str,
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> list[dict[str, Any]]:
    """获取受漏洞影响的项目列表（精简版）。"""
    analyzer = _ensure_index()
    records = analyzer.query(vulnerability_id)

    # 按项目去重
    seen: set[str] = set()
    projects = []
    for r in records:
        pid = r.get("project_id", "") or r.get("project_name", "")
        if pid and pid not in seen:
            seen.add(pid)
            projects.append({
                "project_id": r.get("project_id", ""),
                "project_name": r.get("project_name", ""),
                "component_name": r.get("component_name", ""),
                "component_version": r.get("component_version", ""),
                "severity": r.get("severity", ""),
                "scan_id": r.get("scan_id", ""),
            })

    return projects


def _build_summary(
    vulnerability_id: str,
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """构建影响范围摘要。"""
    if not records:
        return {
            "vulnerability_id": vulnerability_id,
            "affected_projects": 0,
            "affected_components": 0,
            "max_severity": "unknown",
        }

    projects = set()
    components = set()
    severities = []

    for r in records:
        pid = r.get("project_id", "") or r.get("project_name", "")
        if pid:
            projects.add(pid)
        comp = r.get("component_name", "")
        if comp:
            components.add(comp)
        sev = r.get("severity", "")
        if sev:
            severities.append(sev)

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    max_severity = (
        max(severities, key=lambda s: severity_order.get(s, 5)) if severities else "unknown"
    )

    return {
        "vulnerability_id": vulnerability_id,
        "affected_projects": len(projects),
        "affected_components": len(components),
        "max_severity": max_severity,
    }
