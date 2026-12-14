"""AI Copilot 对话端点（内部，服务间凭据保护）。

职责边界（重要）：
- 本端点只做 **LLM 网关**：接收调用方（Java）组装好的 system/user 消息与只读数据上下文，
  调用配置的大模型并返回文本；**不访问业务数据**——权限判定与上下文裁剪都由 Java 侧完成
  （那里才有 MySQL 业务数据与租户过滤）。
- **未配置/未启用大模型时明确返回 503**，绝不假装回答（fail-closed）。
- 不落盘、不落库对话内容；只返回文本，不执行任何工具或代码（防提示注入的最终一道闸）。
- 结构化工具调用（OpenAI 兼容）同样只是**透传**：``tools`` 定义转给模型，
  模型给出的 ``toolCalls`` 原样返回（``arguments`` 保持 JSON 字符串），
  工具由 Java 侧执行——本端点不注册、不执行、也不伪造任何工具结果。

公共实现（配置读取 / endpoint 规整 / 消息与工具校验 / 调用与失败归类）在
``opensca_scanner.service.llm_gateway``，与「修复建议」端点共用同一份代码。
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Header

from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.llm_gateway import (
    call_chat_completion,
    llm_configured,
    llm_settings,
    validate_messages,
    validate_tool_choice,
    validate_tools,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/copilot",
    tags=["internal-copilot"],
    dependencies=[Depends(require_internal_token)],
)

#: 单次请求的硬限制（调用方也应限制，这里是最后一道防线）
# 消息条数上限。结构化 tool calling 是「assistant(tool_calls) + tool(结果)」成对追加，
# 一轮工具调用至少 +2 条；12 条会把"先查数据再提案"的多轮场景卡死（实测报"工具调用已达上限"）。
# 16 条给 4 轮工具调用留出余量，同时仍是有限防护。
MAX_MESSAGES = 16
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
    """把调用方组装好的消息发给大模型并返回文本回答与工具调用。

    Args:
        payload: ``{"messages": [...], "tools": [...], "tool_choice": ...}``
            （system 提示由调用方提供；``tools`` / ``tool_choice`` 可选，
            不传时请求体与改造前逐字节一致，文本协议仍可用）
        actor: 操作者（仅用于日志；审计在 Java 侧）

    Returns:
        ``{"answer": str, "model": str, "usage": dict, "toolCalls": [{"id", "name", "arguments"}]}``
        ``answer`` 在纯工具调用轮次可能为空串；``toolCalls`` 缺省为 ``[]``
        （``arguments`` 是 JSON 字符串，由 Java 侧解析）

    Raises:
        HTTPException: 503（大模型未启用/未配置/出口未放行）、400（消息或工具定义不合法）、
            502（上游失败或回答与工具调用都为空）
    """
    tools = validate_tools(payload.get("tools"))
    tool_choice: Any = None
    if tools is None:
        # tool_choice 单独出现没有意义（上游会 400）；忽略并留痕，便于发现调用方的接线错误
        if payload.get("tool_choice") is not None:
            logger.warning("Copilot 请求带了 tool_choice 但没有可用 tools，已忽略")
    else:
        tool_choice = validate_tool_choice(payload.get("tool_choice"))
    messages = validate_messages(
        payload.get("messages"),
        max_messages=MAX_MESSAGES,
        max_message_chars=MAX_MESSAGE_CHARS,
        structured_tools=tools is not None,
    )
    return call_chat_completion(
        messages, actor=actor, log_label="Copilot", tools=tools, tool_choice=tool_choice
    )
