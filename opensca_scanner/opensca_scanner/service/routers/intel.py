"""情报预警路由。"""

import logging
from typing import Any

from fastapi import APIRouter, Depends

from opensca_scanner.core.intel.intel_collector import (
    intel_state_view,
    run_intel_cycle,
)
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/intel", tags=["情报预警"])


@router.post("/collect")
def trigger_intel_collection(
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> dict[str, Any]:
    """手动触发一次情报采集与匹配流程。"""
    from opensca_scanner.service.db import create_storage

    storage = create_storage()
    scan_results = storage.list_scan_results()

    scanned_components = []
    for scan in scan_results:
        findings = scan.get("findings", [])
        for f in findings:
            if isinstance(f, dict):
                comp = f.get("component", "") or f.get("component_name", "")
                ver = f.get("component_version", "") or f.get("version", "") or f.get("affectedVersion", "")
                if comp:
                    scanned_components.append({
                        "name": comp,
                        "version": ver,
                        "project_id": scan.get("project_id", ""),
                        "project_name": scan.get("project_name", ""),
                        "scan_id": scan.get("scan_id", ""),
                    })

    return run_intel_cycle(scanned_components)


@router.get("/state")
def get_intel_state_endpoint(
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> dict[str, Any]:
    """获取情报采集状态（不含完整已知 id 列表，见 intel_state_view）。"""
    return intel_state_view()


@router.post("/sources")
async def list_sources(
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> dict[str, Any]:
    """获取支持的漏洞情报源列表。

    返回每源的 `enabled`（运行期是否在采集）与 `configured`（是否填了数据接口 URL）
    ——界面据此区分「在跑 / 未配置 / 内置关闭」三种状态，而不是只给静态配置。
    同时用 GET 暴露（见下），便于健康检查与只读调用。
    """
    from opensca_scanner.core.intel.intel_collector import sources_status

    return {"sources": sources_status()}


@router.get("/sources")
def get_sources(
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> dict[str, Any]:
    """同上（GET 版本）：只读查询源状态。"""
    from opensca_scanner.core.intel.intel_collector import sources_status

    return {"sources": sources_status()}
