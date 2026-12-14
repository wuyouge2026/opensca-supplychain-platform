"""AI Copilot 对话端点（内部，服务间凭据保护）。

职责边界（重要）：
- 本端点只做 **LLM 网关**：接收调用方（Java）组装好的 system/user 消息与只读数据上下文，
  调用配置的大模型并返回文本；**不访问业务数据**——权限判定与上下文裁剪都由 Java 侧完成
  （那里才有 MySQL 业务数据与租户过滤）。
- **未配置/未启用大模型时明确返回 503**，绝不假装回答（fail-closed）。
- 不落盘、不落库对话内容；只返回文本，不执行任何工具或代码（防提示注入的最终一道闸）。

公共实现（配置读取 / endpoint 规整 / 消息校验 / 调用与失败归类）在
``opensca_scanner.service.llm_gateway``，与「修复建议」端点共用同一份代码。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header

from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.llm_gateway import (
    call_chat_completion,
    llm_configured,
    llm_settings,
    validate_messages,
)

router = APIRouter(
    prefix="/internal/copilot",
    tags=["internal-copilot"],
    dependencies=[Depends(require_internal_token)],
)

#: 单次请求的硬限制（调用方也应限制，这里是最后一道防线）
MAX_MESSAGES = 12
# 单条消息字符上限。系统提示词由「知识库 + 工具协议 + 动作协议」拼成（实测约 8000+），
# 8000 会把开启写动作后的对话直接顶成 400；20k 仍是有界防护，同时给用户的正常长提问留足余量。
MAX_MESSAGE_CHARS = 20000


def _actor(x_actor: str = Header("", alias="X-OpenSCA-Actor")) -> str:
    return (x_actor or "").strip() or "unknown"


@router.get("/status")
def copilot_status() -> dict[str, Any]:
    """Copilot 是否可用（供前端决定入口可用性）。"""
    settings = llm_settings()
    available = llm_configured(settings)
    return {
        "available": available,
        "enabled": settings["enabled"],
        "endpoint_configured": bool(settings["endpoint"]),
        "api_key_configured": bool(settings["api_key"]),
        "model": settings["model"],
    }


@router.post("/chat")
def copilot_chat(payload: dict[str, Any], actor: str = Depends(_actor)) -> dict[str, Any]:
    """把调用方组装好的消息发给大模型并返回文本回答。

    Args:
        payload: ``{"messages": [{"role": ..., "content": ...}]}``（system 提示由调用方提供）
        actor: 操作者（仅用于日志；审计在 Java 侧）

    Returns:
        ``{"answer": str, "model": str, "usage": dict}``

    Raises:
        HTTPException: 503（大模型未启用/未配置）、400（消息不合法）、502（上游失败）
    """
    messages = validate_messages(
        payload.get("messages"),
        max_messages=MAX_MESSAGES,
        max_message_chars=MAX_MESSAGE_CHARS,
    )
    return call_chat_completion(messages, actor=actor, log_label="Copilot")
