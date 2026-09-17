"""AI 分析的服务间内部端点。

单一前门架构下，浏览器只访问 Java 后端；Java 在完成用户鉴权与租户归属判定后，
把风险发现负载交给本端点分析。

为什么按「负载」而不是按 finding id：两侧存储不同（Java 用 MySQL，本服务用扫描结果
存储），Java 侧的 findingId 在本服务中不存在，直接用 id 查会必然 404。由 Java 提供
负载既可复用同一个检测器，也避免引入跨服务 id 对应关系。
"""

import logging
from typing import Any

from fastapi import APIRouter, Depends

from opensca_scanner.core.nlp.false_positive_detector import create_detector
from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/ai",
    tags=["internal-ai"],
    # 内部接口统一要求服务间凭据（fail-closed）；不接受匿名与普通用户凭据
    dependencies=[Depends(require_internal_token)],
)

detector = create_detector()


@router.post("/suggestion")
def analyze_finding(payload: dict[str, Any]) -> dict[str, Any]:
    """对给定风险发现负载做 AI 误报分析。

    Args:
        payload: 风险发现负载，字段与扫描结果中的 finding 一致
            （severity、rule_id、description、recommendation、component_name、
            extra_data 等，均为可选）。

    Returns:
        含 ``finding_id``、``suggestion``、``model_version`` 的字典。
    """
    suggestion = detector.predict(payload)
    finding_id = payload.get("finding_id") or payload.get("id") or ""
    return {
        "finding_id": str(finding_id),
        "suggestion": suggestion,
        "model_version": "rule-baseline-v1",
    }
