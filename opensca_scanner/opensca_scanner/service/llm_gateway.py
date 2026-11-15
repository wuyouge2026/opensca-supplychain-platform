"""LLM 网关的公共实现（服务间内部端点共用）。

职责边界（重要）：
- 只做 **LLM 网关**：接收调用方（Java）组装好的消息，调用配置的大模型并返回文本；
  **不访问业务数据**——权限判定与上下文裁剪都由 Java 侧完成（那里才有 MySQL 业务数据与租户过滤）。
- **未配置/未启用大模型时明确 503**，绝不假装回答（fail-closed）。
- 不落盘、不落库正文；只返回文本，不执行任何工具或代码（防提示注入的最后一道闸）。

为什么抽成公共模块：Copilot 对话与修复建议是两个不同能力（提示词、版本、失败语义都不同），
但"读 LLM 配置 → 规整 endpoint → 调用 → 解析 → 归类失败"这套过程完全一致；
各写一份意味着以后修 bug 只会修到一半。
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import HTTPException

from opensca_scanner.core.llm_egress import LlmEgressError, assert_egress_allowed

logger = logging.getLogger(__name__)


def llm_settings() -> dict[str, Any]:
    """读取全局 AI 配置中的 LLM 设置。

    通过应用自身的配置 helper 读取（与 /api/system/config 同源），避免另建存储实例导致
    读到旧值；延迟导入以规避循环依赖。
    """
    from opensca_scanner.service.fastapi_app import _SYSTEM_CONFIG, _load_named_config

    config = _load_named_config("system_config", _SYSTEM_CONFIG)
    return {
        "enabled": bool(config.get("llm_enabled")),
        "endpoint": str(config.get("llm_endpoint") or "").strip(),
        "api_key": str(config.get("llm_api_key") or "").strip(),
        "model": str(config.get("llm_model") or "").strip(),
        "temperature": float(config.get("llm_temperature") or 0.2),
        "timeout": float(config.get("llm_timeout_seconds") or 60),
    }


def llm_configured(settings: dict[str, Any]) -> bool:
    """大模型是否已启用且配置完整。"""
    return bool(settings["enabled"] and settings["endpoint"] and settings["api_key"])


def normalize_endpoint(endpoint: str) -> str:
    """把常见的 base URL 规整为 chat completions 路径。

    许多 OpenAI 兼容服务控制台给出的是 base URL（如 ``https://host/v1``），直接 POST 会 404。
    这里**只在明确的 base 形态**（以 ``/v1`` 结尾）时补全 ``/chat/completions``，
    避免破坏自定义路径。

    Args:
        endpoint: 配置中的 Endpoint

    Returns:
        规整后的 Endpoint
    """
    text = (endpoint or "").strip().rstrip("/")
    if text.endswith("/v1"):
        return text + "/chat/completions"
    return text


def validate_messages(
    messages: Any, *, max_messages: int, max_message_chars: int
) -> list[dict[str, str]]:
    """校验并规整消息列表（角色白名单 + 长度与条数上限）。

    Args:
        messages: 调用方提交的消息数组
        max_messages: 条数硬上限
        max_message_chars: 单条字符数硬上限

    Returns:
        清洗后的消息列表

    Raises:
        HTTPException: 400（结构/角色/长度不合法，或清洗后为空）
    """
    if not isinstance(messages, list) or not messages:
        raise HTTPException(status_code=400, detail="messages 不能为空")
    if len(messages) > max_messages:
        raise HTTPException(status_code=400, detail=f"对话轮次过多（上限 {max_messages} 条消息）")
    cleaned: list[dict[str, str]] = []
    for index, item in enumerate(messages):
        if not isinstance(item, dict):
            raise HTTPException(status_code=400, detail=f"第 {index + 1} 条消息格式不正确")
        role = str(item.get("role") or "").strip()
        content = str(item.get("content") or "")
        if role not in {"system", "user", "assistant"}:
            raise HTTPException(status_code=400, detail=f"不支持的消息角色: {role}")
        if len(content) > max_message_chars:
            raise HTTPException(
                status_code=400,
                detail=f"第 {index + 1} 条消息过长（上限 {max_message_chars} 字符）",
            )
        if not content.strip():
            continue
        cleaned.append({"role": role, "content": content})
    if not cleaned:
        raise HTTPException(status_code=400, detail="消息内容为空")
    return cleaned


def call_chat_completion(
    messages: list[dict[str, str]], *, actor: str, log_label: str
) -> dict[str, Any]:
    """调用配置的大模型并返回文本回答。

    Args:
        messages: 已校验的消息列表
        actor: 操作者（仅用于日志；审计在 Java 侧）
        log_label: 日志前缀（如 "Copilot"/"修复建议"），便于定位是哪条链路出问题

    Returns:
        ``{"answer": str, "model": str, "usage": dict}``

    Raises:
        HTTPException: 503（未启用/未配置）、502（上游网络失败、4xx/5xx、不可解析、空回答）
    """
    settings = llm_settings()
    if not llm_configured(settings):
        raise HTTPException(
            status_code=503,
            detail="AI 大模型未启用或未配置：请在「AI 大模型配置」中启用 LLM 并填写 Endpoint 与 API Key",
        )

    # 出口门禁（问题清单第 9 项）：Copilot/修复建议会把业务文本发到第三方端点，
    # 默认只允许白名单主机；未放行时明确 503 并说明原因，不静默降级成"空回答"。
    try:
        assert_egress_allowed(settings["endpoint"])
    except LlmEgressError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"AI 大模型出口未放行：{exc}",
        ) from exc

    import httpx

    body: dict[str, Any] = {
        "model": settings["model"] or "default",
        "messages": messages,
        "temperature": settings["temperature"],
        "stream": False,
    }
    try:
        with httpx.Client(timeout=settings["timeout"]) as client:
            response = client.post(
                normalize_endpoint(settings["endpoint"]),
                headers={
                    "Authorization": f"Bearer {settings['api_key']}",
                    "Content-Type": "application/json",
                },
                json=body,
            )
    except Exception as exc:  # 网络/超时：给出可读原因，但不泄露凭据
        logger.warning("%s 调用大模型失败（操作者 %s）: %s", log_label, actor, exc)
        raise HTTPException(status_code=502, detail=f"调用大模型失败: {type(exc).__name__}") from exc

    if response.status_code >= 400:
        logger.warning("%s 大模型返回 %s（操作者 %s）", log_label, response.status_code, actor)
        hint = (
            "；请确认 Endpoint 是否为完整的 chat completions 路径（通常以 /v1/chat/completions 结尾）"
            if response.status_code == 404
            else ""
        )
        raise HTTPException(
            status_code=502,
            detail=f"大模型返回错误（HTTP {response.status_code}）{hint}",
        )

    try:
        data = response.json()
        answer = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        usage = data.get("usage") or {}
    except Exception as exc:
        raise HTTPException(status_code=502, detail="大模型返回内容无法解析") from exc

    if not str(answer).strip():
        raise HTTPException(status_code=502, detail="大模型返回了空回答")

    logger.info(
        "%s 生成完成（操作者 %s，消息 %d 条，回答 %d 字符）",
        log_label,
        actor,
        len(messages),
        len(str(answer)),
    )
    return {
        "answer": str(answer),
        "model": data.get("model") or settings["model"],
        "usage": usage,
    }
