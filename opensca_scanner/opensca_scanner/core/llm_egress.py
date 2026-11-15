"""LLM 外发数据的出口门禁（问题清单第 9 项）。

为什么需要：LLM 辅助能力会把 **CVE 描述、组件名、代码片段**发到第三方端点。
在涉密/内网交付场景里这不是"功能开关"，而是**数据出境**——必须默认拒绝，
由部署方显式放行。修复前的问题是：只要填了 Endpoint + API Key，数据就无条件
发出去，本地没有任何出口白名单，也没有关掉它的办法。

三种模式（``OPENSCA_LLM_EGRESS``）：

- ``allowlist``（默认）：只允许 ``OPENSCA_ALLOWED_OUTBOUND_HOSTS`` 里的主机；
  该变量为空时等价于"全拒"——即部署方什么都没说，就不发。
- ``deny``：整体禁止外部 LLM（涉密环境用这个）。
- ``allow``：不限制主机（仅在明确接受外发的环境使用）。

设计取向与 ``core/scan_guard.py`` 一致：**无法确认就拒绝**，但拒绝要说清楚原因，
由调用方降级并如实上报（"出口未放行" ≠ "没有风险"）。
"""

from __future__ import annotations

import logging
import os
from urllib.parse import urlparse

from opensca_scanner.core.scan_guard import allowed_outbound_hosts

logger = logging.getLogger(__name__)

MODE_ENV = "OPENSCA_LLM_EGRESS"
MODE_ALLOWLIST = "allowlist"
MODE_DENY = "deny"
MODE_ALLOW = "allow"
_DEFAULT_MODE = MODE_ALLOWLIST
_MODES = {MODE_ALLOWLIST, MODE_DENY, MODE_ALLOW}


class LlmEgressError(RuntimeError):
    """LLM 出口未放行。

    调用方应捕获它并**降级**（走模板/规则路径），同时把原因带进结果——
    静默跳过会让用户把"没查"读成"没问题"。
    """


def llm_egress_mode() -> str:
    """当前出口模式（每次调用读取，便于运行时切换）。

    Returns:
        ``allowlist`` / ``deny`` / ``allow``；非法值按 ``allowlist`` 处理并告警。
    """
    raw = (os.environ.get(MODE_ENV) or "").strip().lower()
    if raw in _MODES:
        return raw
    if raw:
        logger.warning("无法识别的 %s=%r，按默认 allowlist 处理", MODE_ENV, raw)
    return _DEFAULT_MODE


def egress_decision(endpoint: str) -> tuple[bool, str]:
    """判断是否允许把数据发往该 LLM 端点。

    Args:
        endpoint: LLM 接口 URL（如 ``https://api.deepseek.com/v1/chat/completions``）

    Returns:
        ``(是否放行, 原因)``；拒绝时原因为可直接展示给运维的可操作提示。
    """
    mode = llm_egress_mode()
    if mode == MODE_DENY:
        return False, f"LLM 外发已整体禁止（{MODE_ENV}=deny）"

    host = (urlparse((endpoint or "").strip()).hostname or "").strip().lower()
    if not host:
        return False, f"LLM endpoint 无法解析出主机名: {endpoint!r}"

    if mode == MODE_ALLOW:
        return True, f"{MODE_ENV}=allow，未限制外发主机"

    allowlist = allowed_outbound_hosts()
    if host in allowlist:
        return True, f"主机 {host} 已在 OPENSCA_ALLOWED_OUTBOUND_HOSTS 中放行"
    if not allowlist:
        return False, (
            f"LLM 外发默认拒绝：请把 {host} 加入 OPENSCA_ALLOWED_OUTBOUND_HOSTS，"
            f"或显式设置 {MODE_ENV}=allow（涉密环境请保持 deny）"
        )
    return False, (
        f"主机 {host} 不在 OPENSCA_ALLOWED_OUTBOUND_HOSTS（当前放行: {', '.join(sorted(allowlist))}）"
    )


def assert_egress_allowed(endpoint: str) -> None:
    """允许则静默返回，否则抛 :class:`LlmEgressError`。

    Args:
        endpoint: 目标 LLM 接口 URL

    Raises:
        LlmEgressError: 出口未放行。
    """
    allowed, reason = egress_decision(endpoint)
    if not allowed:
        logger.warning("阻断 LLM 外发: %s", reason)
        raise LlmEgressError(reason)


def describe() -> dict:
    """出口门禁现状（供状态接口/自检上报，不泄露 API Key）。"""
    return {
        "mode": llm_egress_mode(),
        "allowlist": sorted(allowed_outbound_hosts()),
        "modeEnv": MODE_ENV,
    }
