"""LLM 网关的公共实现（服务间内部端点共用）。

职责边界（重要）：
- 只做 **LLM 网关**：接收调用方（Java）组装好的消息，调用配置的大模型并返回文本；
  **不访问业务数据**——权限判定与上下文裁剪都由 Java 侧完成（那里才有 MySQL 业务数据与租户过滤）。
- **未配置/未启用大模型时明确 503**，绝不假装回答（fail-closed）。
- 不落盘、不落库正文；只返回文本，不执行任何工具或代码（防提示注入的最后一道闸）。
- **结构化工具调用（OpenAI 兼容）只是透传**：``tools`` 定义转给模型，模型的 ``tool_calls``
  原样（``arguments`` 保持 JSON 字符串）返回给 Java 侧；工具由 Java 侧执行，
  本模块**不执行、不校验也不伪造**任何工具结果。

为什么抽成公共模块：Copilot 对话与修复建议是两个不同能力（提示词、版本、失败语义都不同），
但"读 LLM 配置 → 规整 endpoint → 调用 → 解析 → 归类失败"这套过程完全一致；
各写一份意味着以后修 bug 只会修到一半。
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from fastapi import HTTPException

from opensca_scanner.core.llm_egress import LlmEgressError, assert_egress_allowed

logger = logging.getLogger(__name__)

#: 单次请求可携带的工具定义条数上限（防御性有界，防止上游请求体被无限放大）
MAX_TOOLS = 64

#: 工具定义（序列化后）的字符上限。与单条消息同一量级：一个工具集合不该比整段对话还大
MAX_TOOLS_CHARS = 20000

#: OpenAI function name 规范：``[a-zA-Z0-9_-]{1,64}``。
#: 现有工具名/动作 id 带点（``findings.stats``），由 Java 侧换下划线后再送进来；
#: 这里 fail-fast 给出可读 400，而不是让上游 400 变成含糊的 502。
_TOOL_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

#: 标准的 tool_choice 取值（字符串形态）；对象形态用于强制指定某个函数
_TOOL_CHOICE_VALUES = frozenset({"auto", "none", "required"})

#: 标准工具回灌所需的附加字段（**按角色白名单**）。清洗后的消息是重建出来的：
#: 只有这里列出的字段会被保留，其余一律丢弃——不把调用方的任意 JSON 原样转给上游。
#: - ``assistant``：``tool_calls``（本轮要调用的工具）+ ``name``（参与者名）
#: - ``tool``：``tool_call_id``（对应哪次调用）+ ``name``（被调用的函数名）
_TOOL_EXTRA_FIELDS: dict[str, tuple[str, ...]] = {
    "assistant": ("tool_calls", "name"),
    "tool": ("tool_call_id", "name"),
}


def llm_settings() -> dict[str, Any]:
    """读取全局 AI 配置中的 LLM 设置。

    通过应用自身的配置 helper 读取（与 /api/system/config 同源），避免另建存储实例导致
    读到旧值；延迟导入以规避循环依赖。
    """
    from opensca_scanner.service.runtime_config import configured_path, load_system_config

    # 切流后（opensca-ai sidecar 设置 OPENSCA_SYSTEM_CONFIG_FILE）读 Go 的
    # /app/data/system_config.json（单一事实源，避免旧 Python 存储里的 ai_enabled=true 泄漏）；
    # 未设置时保持旧 api/worker 行为（读应用自身存储）。
    if configured_path():
        config = load_system_config()
    else:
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


def validate_tools(tools: Any) -> list[dict[str, Any]] | None:
    """校验并规整调用方给出的工具定义（OpenAI ``tools`` 形态）。

    只做**形状**校验与重建：白名单字段透传给模型，未知字段丢弃。工具由 Java 侧执行，
    本模块不注册、不执行、也不缓存任何工具。

    Args:
        tools: 请求里的 ``tools``（未提供时为 None）

    Returns:
        规整后的工具列表；未提供（或空数组）时返回 ``None``——此时请求体里**不出现**
        ``tools`` 字段，行为与改造前完全一致

    Raises:
        HTTPException: 400（结构不合法、名字不符合 OpenAI 规范、超过条数或长度上限）
    """
    if not tools:
        # None 与 [] 同等对待：调用方开关关闭时多传一个空数组不应该让整轮 400
        return None
    if not isinstance(tools, list):
        raise HTTPException(status_code=400, detail="tools 必须是数组")
    if len(tools) > MAX_TOOLS:
        raise HTTPException(status_code=400, detail=f"工具数量过多（上限 {MAX_TOOLS} 个）")
    cleaned: list[dict[str, Any]] = []
    for index, item in enumerate(tools):
        if not isinstance(item, dict):
            raise HTTPException(status_code=400, detail=f"第 {index + 1} 个工具格式不正确")
        if str(item.get("type") or "").strip() != "function":
            raise HTTPException(
                status_code=400, detail=f"第 {index + 1} 个工具类型不支持（仅支持 function）"
            )
        function = item.get("function")
        if not isinstance(function, dict):
            raise HTTPException(status_code=400, detail=f"第 {index + 1} 个工具缺少 function 定义")
        name = str(function.get("name") or "").strip()
        if not _TOOL_NAME_PATTERN.match(name):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"第 {index + 1} 个工具的 name 不符合 OpenAI 规范（[a-zA-Z0-9_-]{{1,64}}）："
                    f"{name!r}；调用方需先把点号替换为下划线"
                ),
            )
        entry: dict[str, Any] = {"type": "function", "function": {"name": name}}
        description = function.get("description")
        if isinstance(description, str) and description:
            entry["function"]["description"] = description
        parameters = function.get("parameters")
        if parameters is not None:
            if not isinstance(parameters, dict):
                raise HTTPException(
                    status_code=400,
                    detail=f"第 {index + 1} 个工具的 parameters 必须是 JSON Schema 对象",
                )
            entry["function"]["parameters"] = parameters
        cleaned.append(entry)
    if len(json.dumps(cleaned, ensure_ascii=False)) > MAX_TOOLS_CHARS:
        raise HTTPException(status_code=400, detail=f"工具定义过大（上限 {MAX_TOOLS_CHARS} 字符）")
    return cleaned


def validate_tool_choice(tool_choice: Any) -> Any:
    """校验并规整 ``tool_choice``（仅在同时提供了 ``tools`` 时调用）。

    Args:
        tool_choice: ``"auto"`` / ``"none"`` / ``"required"``，或
            ``{"type": "function", "function": {"name": ...}}``；``None`` 表示不指定

    Returns:
        规整后的 ``tool_choice``（未提供时为 ``None``）

    Raises:
        HTTPException: 400（取值不合法）
    """
    if tool_choice is None:
        return None
    if isinstance(tool_choice, str):
        value = tool_choice.strip()
        if value not in _TOOL_CHOICE_VALUES:
            raise HTTPException(
                status_code=400,
                detail=f"tool_choice 取值不支持：{value!r}（可选 {sorted(_TOOL_CHOICE_VALUES)}）",
            )
        return value
    if isinstance(tool_choice, dict):
        if str(tool_choice.get("type") or "").strip() != "function":
            raise HTTPException(status_code=400, detail="tool_choice 对象形态只支持 function")
        function = tool_choice.get("function")
        name = str((function or {}).get("name") or "").strip() if isinstance(function, dict) else ""
        if not _TOOL_NAME_PATTERN.match(name):
            raise HTTPException(
                status_code=400, detail=f"tool_choice.function.name 不符合 OpenAI 规范：{name!r}"
            )
        return {"type": "function", "function": {"name": name}}
    raise HTTPException(status_code=400, detail="tool_choice 必须是字符串或对象")


def _normalize_inbound_tool_calls(raw: Any, *, index: int) -> list[dict[str, Any]]:
    """校验并重建 ``assistant.tool_calls``（标准 OpenAI 形态）。

    这里**严格**校验（不静默丢弃）：调用方自己给的调用与本轮的 ``role:"tool"`` 结果
    必须按 ``id`` 对齐，若悄悄丢掉一条，上游只会报更含糊的错。

    Raises:
        HTTPException: 400（结构不合法）
    """
    if not isinstance(raw, list):
        raise HTTPException(
            status_code=400, detail=f"第 {index + 1} 条消息的 tool_calls 必须是数组"
        )
    normalized: list[dict[str, Any]] = []
    for position, call in enumerate(raw):
        label = f"第 {index + 1} 条消息的第 {position + 1} 个 tool_call"
        if not isinstance(call, dict):
            raise HTTPException(status_code=400, detail=f"{label} 格式不正确")
        call_id = str(call.get("id") or "").strip()
        function = call.get("function")
        if not isinstance(function, dict):
            raise HTTPException(status_code=400, detail=f"{label} 缺少 function 定义")
        name = str(function.get("name") or "").strip()
        if not call_id or not name:
            raise HTTPException(status_code=400, detail=f"{label} 缺少 id 或 function.name")
        arguments = function.get("arguments")
        if not isinstance(arguments, str):
            raise HTTPException(
                status_code=400, detail=f"{label} 的 function.arguments 必须是 JSON 字符串"
            )
        normalized.append(
            {"id": call_id, "type": "function", "function": {"name": name, "arguments": arguments}}
        )
    return normalized


def _extract_tool_fields(role: str, item: dict[str, Any], *, index: int) -> dict[str, Any]:
    """按角色提取标准工具字段（只取白名单内的字段，并重建为标准形态）。"""
    fields: dict[str, Any] = {}
    if role not in _TOOL_EXTRA_FIELDS:
        return fields
    name = item.get("name")
    if isinstance(name, str) and name.strip():
        fields["name"] = name.strip()
    if role == "assistant" and item.get("tool_calls") is not None:
        tool_calls = _normalize_inbound_tool_calls(item.get("tool_calls"), index=index)
        if tool_calls:
            fields["tool_calls"] = tool_calls
    if role == "tool":
        tool_call_id = item.get("tool_call_id")
        if isinstance(tool_call_id, str) and tool_call_id.strip():
            fields["tool_call_id"] = tool_call_id.strip()
    return fields


def validate_messages(
    messages: Any, *, max_messages: int, max_message_chars: int, structured_tools: bool = False
) -> list[dict[str, Any]]:
    """校验并规整消息列表（角色白名单 + 长度与条数上限）。

    ``structured_tools=True`` 时放开**标准工具回灌形态**（OpenAI 兼容）：
    ``role:"tool"`` 消息、``assistant.tool_calls``、``tool.tool_call_id`` 与 ``name``。
    这是多轮工具循环的前提——纯工具调用轮次的 ``assistant.content`` **就是空串**，
    按"空内容即丢弃"处理会把这一轮的调用意图整条丢掉。
    未开启时行为与改造前**逐字节一致**：只保留 ``{role, content}``，``role:"tool"`` 仍被拒。

    Args:
        messages: 调用方提交的消息数组
        max_messages: 条数硬上限
        max_message_chars: 单条字符数硬上限（``content`` 与工具字段合计）
        structured_tools: 调用方是否启用了结构化工具调用（请求里带了 ``tools``）

    Returns:
        清洗后的消息列表

    Raises:
        HTTPException: 400（结构/角色/长度不合法，或清洗后为空）
    """
    if not isinstance(messages, list) or not messages:
        raise HTTPException(status_code=400, detail="messages 不能为空")
    if len(messages) > max_messages:
        raise HTTPException(status_code=400, detail=f"对话轮次过多（上限 {max_messages} 条消息）")
    roles = {"system", "user", "assistant"}
    if structured_tools:
        roles.add("tool")
    cleaned: list[dict[str, Any]] = []
    for index, item in enumerate(messages):
        if not isinstance(item, dict):
            raise HTTPException(status_code=400, detail=f"第 {index + 1} 条消息格式不正确")
        role = str(item.get("role") or "").strip()
        content = str(item.get("content") or "")
        if role not in roles:
            raise HTTPException(status_code=400, detail=f"不支持的消息角色: {role}")
        if len(content) > max_message_chars:
            raise HTTPException(
                status_code=400,
                detail=f"第 {index + 1} 条消息过长（上限 {max_message_chars} 字符）",
            )
        entry: dict[str, Any] = {"role": role, "content": content}
        if structured_tools:
            extras = _extract_tool_fields(role, item, index=index)
            if role == "tool" and "tool_call_id" not in extras:
                raise HTTPException(
                    status_code=400, detail=f"第 {index + 1} 条消息（role=tool）缺少 tool_call_id"
                )
            if extras:
                # 工具字段同样计入单条上限：否则大段数据塞进 arguments 就能绕过 content 的上限
                if len(content) + len(json.dumps(extras, ensure_ascii=False)) > max_message_chars:
                    raise HTTPException(
                        status_code=400,
                        detail=f"第 {index + 1} 条消息过长（上限 {max_message_chars} 字符）",
                    )
                entry.update(extras)
        # 空内容照旧跳过；**例外**：纯工具调用轮次的 assistant.content 就是空串
        if not content.strip() and not entry.get("tool_calls"):
            continue
        cleaned.append(entry)
    if not cleaned:
        raise HTTPException(status_code=400, detail="消息内容为空")
    return cleaned


def parse_tool_calls(raw: Any) -> list[dict[str, str]]:
    """把上游 ``message.tool_calls`` 规整为 ``[{id, name, arguments}]``。

    ``arguments`` 原样保留为 **JSON 字符串**（网关实测如此，与 OpenAI 一致），由 Java 侧解析。
    畸形条目逐条丢弃并记日志：上游偶发一条坏调用不该让整轮变成"无法解析"，
    也不该让调用方拿到半真半假的结构。

    Args:
        raw: ``choices[0].message.tool_calls``

    Returns:
        ``[{"id": str, "name": str, "arguments": str}]``；没有则为 ``[]``
    """
    if not isinstance(raw, list):
        return []
    parsed: list[dict[str, str]] = []
    for call in raw:
        if not isinstance(call, dict):
            logger.warning("忽略非对象 tool_call（类型 %s）", type(call).__name__)
            continue
        call_type = str(call.get("type") or "function").strip()
        function = call.get("function")
        if call_type != "function" or not isinstance(function, dict):
            logger.warning("忽略非 function 形态的 tool_call（type=%s）", call_type)
            continue
        name = str(function.get("name") or "").strip()
        if not name:
            logger.warning("忽略缺少 function.name 的 tool_call")
            continue
        arguments = function.get("arguments")
        if not isinstance(arguments, str):
            # 少数兼容实现会给对象；对 Java 侧的契约恒定为"JSON 字符串"，这里序列化回去
            arguments = json.dumps({} if arguments is None else arguments, ensure_ascii=False)
        parsed.append({"id": str(call.get("id") or ""), "name": name, "arguments": arguments})
    return parsed


def call_chat_completion(
    messages: list[dict[str, Any]],
    *,
    actor: str,
    log_label: str,
    tools: list[dict[str, Any]] | None = None,
    tool_choice: Any = None,
) -> dict[str, Any]:
    """调用配置的大模型并返回回答与工具调用。

    Args:
        messages: 已校验的消息列表
        actor: 操作者（仅用于日志；审计在 Java 侧）
        log_label: 日志前缀（如 "Copilot"/"修复建议"），便于定位是哪条链路出问题
        tools: 已校验的工具定义；``None``/空表示本次不使用结构化工具调用
        tool_choice: 已校验的 ``tool_choice``（仅在有 ``tools`` 时才生效）

    Returns:
        ``{"answer": str, "model": str, "usage": dict, "toolCalls": list}``。
        ``answer`` 在纯工具调用轮次可能是空串；``toolCalls`` 缺省为 ``[]``，
        每项为 ``{"id", "name", "arguments"}``（``arguments`` 是 JSON 字符串）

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
    # 只有调用方明确启用了结构化工具调用才加这两个字段：不传时请求体与改造前
    # **逐字节一致**（文本协议 + 调用方 fallback 仍可用）。
    # tool_choice 单独出现没有意义（上游会 400），故只在有 tools 时透传。
    if tools:
        body["tools"] = tools
        if tool_choice is not None:
            body["tool_choice"] = tool_choice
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
        # 上游错误体透传（截断防刷屏）：网关类上游（magpie 等）502 的响应体里通常有
        # 具体原因（上游推理服务挂/排队超时/模型名不存在），只透状态码会让排障退化成猜。
        body_snippet = ""
        try:
            body_snippet = (response.text or "").strip().replace("\n", " ")[:300]
        except Exception:  # noqa: BLE001 —— 读响应体失败不影响主流程
            body_snippet = ""
        raise HTTPException(
            status_code=502,
            detail=f"大模型返回错误（HTTP {response.status_code}）{hint}"
                   + (f"；上游响应：{body_snippet}" if body_snippet else ""),
        )

    try:
        data = response.json()
        message = (data.get("choices") or [{}])[0].get("message", {})
        answer = message.get("content", "")
        usage = data.get("usage") or {}
    except Exception as exc:
        raise HTTPException(status_code=502, detail="大模型返回内容无法解析") from exc

    tool_calls = parse_tool_calls(message.get("tool_calls") if isinstance(message, dict) else None)

    # 纯工具调用轮次的 content 就是空串（网关实测）：此时**不是**空回答错误，
    # 否则标准工具循环每一轮都会 502。两者都空才算模型没产出。
    if not str(answer).strip() and not tool_calls:
        raise HTTPException(status_code=502, detail="大模型返回了空回答")

    logger.info(
        "%s 生成完成（操作者 %s，消息 %d 条，回答 %d 字符，工具调用 %d 条）",
        log_label,
        actor,
        len(messages),
        len(str(answer)),
        len(tool_calls),
    )
    return {
        "answer": str(answer),
        "model": data.get("model") or settings["model"],
        "usage": usage,
        "toolCalls": tool_calls,
    }
