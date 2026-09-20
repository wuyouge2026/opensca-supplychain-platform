"""供应链拓扑（依赖图）的服务间内部端点。

为什么把图算法留在扫描服务：`core/analysis/supply_chain_graph.py` 是唯一实现，
Java 侧只负责取数（组件/依赖/发现）与展示；两端各写一遍必然出现口径漂移
（"页面上算出来的关键路径和报告里的不一样"）。

为什么按**负载**而不是按 id 调用：两侧存储不同（Java 用 MySQL，本服务用扫描结果存储），
Java 的 scanTaskId 在本服务并不存在，用 id 查必然 404（与 internal_ai 同一考量）。
"""

import logging
from typing import Any

from fastapi import APIRouter, Depends

from opensca_scanner.core.analysis.supply_chain_graph import build_graph, summarize
from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/graph",
    tags=["internal-graph"],
    # 内部接口统一要求服务间凭据（fail-closed）；不接受匿名与普通用户凭据
    dependencies=[Depends(require_internal_token)],
)


@router.post("/supply-chain")
def supply_chain_graph(payload: dict[str, Any]) -> dict[str, Any]:
    """按负载计算依赖拓扑：建图 + 节点评分 + 关键路径 + 报告摘要。

    Args:
        payload: ``components``（CycloneDX components 或简化清单）、``dependencies``
            （CycloneDX dependencies：``[{ref, dependsOn: [...]}]``）、``findings``
            （``[{component, severity}]``）、``binary_components``（可选，二进制成分）、
            ``severity_weights``（可选覆盖）、``top_n``（摘要里 Top 节点数，默认 5）。

    Returns:
        图结构 + 摘要：``{"nodes": [], "edges": [], "criticalPath": [], "stats": {}, "summary": {}}``
    """
    graph = build_graph(
        payload.get("components") or [],
        payload.get("dependencies") or [],
        findings=payload.get("findings") or [],
        binary_components=payload.get("binary_components") or [],
        severity_weights=payload.get("severity_weights") or None,
    )
    try:
        top_n = int(payload.get("top_n") or 5)
    except (TypeError, ValueError):
        top_n = 5
    graph["summary"] = summarize(graph, top_n=max(1, top_n))
    logger.info(
        "供应链拓扑计算完成：节点 %s，边 %s，未解析依赖 %s",
        graph["stats"]["nodes"],
        graph["stats"]["edges"],
        graph["stats"]["unresolvedDependencies"],
    )
    return graph
