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

from opensca_scanner.core.nlp.false_positive_detector import create_detector_from_config
from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/ai",
    tags=["internal-ai"],
    # 内部接口统一要求服务间凭据（fail-closed）；不接受匿名与普通用户凭据
    dependencies=[Depends(require_internal_token)],
)

# 注：不再在导入期创建检测器。模型可用性由每次请求携带的 ai_config 决定
# （修复缺陷 D11：导入期创建会让平台切换模型后本进程永远用旧模型，且失败只能静默兜底）。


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
    detector, reason = create_detector_from_config(payload.get("ai_config"))
    finding_id = payload.get("finding_id") or payload.get("id") or ""
    if detector is None:
        # 无可用模型：明确标记为规则兜底，不把恒定的 0.5 伪装成 AI 结论（缺陷 D11）
        return {
            "finding_id": str(finding_id),
            "suggestion": {
                "is_fp": False,
                "fp_probability": 0.5,
                "explanation": reason or "规则兜底",
                "source": "rule",
            },
            "model_version": "rule-baseline-v1",
            "degraded": True,
            "reason": reason,
        }
    suggestion = detector.predict(payload)
    # 即使模型可用，也把「实际用了哪个模型」告诉调用方，便于界面/报告展示
    model_path = str((payload.get("ai_config") or {}).get("ai_model_path") or "fp-detector")
    return {
        "finding_id": str(finding_id),
        "suggestion": suggestion,
        "model_version": model_path,
        "degraded": bool(reason),
        "reason": reason,
    }
