"""Copilot 结构化 tool calling 的契约守卫（scanner 侧）。

背景（见 ``docs/superpowers/specs/2026-12-14-structured-tool-calling-design.md``）：
模型在文本里手写 JSON/XML 这条路的成功率约 1/5，改走 OpenAI 兼容的结构化工具调用。
scanner 只做网关：透传 ``tools`` / ``tool_choice``，把上游 ``choices[0].message.tool_calls``
原样解析成 ``toolCalls``（``arguments`` 保持 JSON 字符串），**仍然不执行任何工具**。

本文件锁死四条不变式：
1. 不传 ``tools`` 时请求体与改造前逐字节一致（文本协议仍可用）；
2. 传了 ``tools`` / ``tool_choice`` 就必须原样出现在上游请求体里；
3. 消息清洗必须放行标准回灌形态（``assistant.tool_calls`` + ``role:"tool"`` 的
   ``tool_call_id`` / ``name``），但长度与角色白名单这两道闸不能被拆掉；
4. 纯工具调用轮次 ``content`` 为空**不是**"空回答"错误，两者都空才 502。
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi import HTTPException

import opensca_scanner.service.llm_gateway as gateway
from opensca_scanner.service.routers.internal_copilot import (
    MAX_MESSAGE_CHARS,
    MAX_MESSAGES,
    copilot_chat,
)

ENDPOINT = "https://llm.internal.example/v1/chat/completions"

#: 网关实测返回的 tool_call（arguments 是 **JSON 字符串**，不是对象）
WIRE_TOOL_CALL = {
    "id": "call_5b0e",
    "type": "function",
    "function": {"name": "findings_stats", "arguments": '{"projectId": 55, "severity": "high"}'},
}

#: 网关实测的纯工具调用轮次：content 为空串
PURE_TOOL_CALL_MESSAGE = {"content": "", "tool_calls": [WIRE_TOOL_CALL]}

#: 一个最小但合法的工具定义（JSON Schema 片段与 Spring 侧同形）
STATS_TOOL = {
    "type": "function",
    "function": {
        "name": "findings_stats",
        "description": "按严重级别统计风险发现数量",
        "parameters": {
            "type": "object",
            "properties": {"projectId": {"type": "integer"}, "severity": {"type": "string"}},
            "required": ["projectId"],
        },
    },
}


class _FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.status_code = 200

    def json(self) -> dict[str, Any]:
        return self._payload


class _FakeHttp:
    """替换 ``httpx.Client``：捕获真正发往网关的请求体，回放用例设定的上游响应。"""

    body: dict[str, Any] | None = None
    response: dict[str, Any] = {}

    @classmethod
    def respond(cls, payload: dict[str, Any]) -> None:
        cls.response = payload

    def __init__(self, timeout: float | None = None) -> None:
        self.timeout = timeout

    def __enter__(self) -> _FakeHttp:
        return self

    def __exit__(self, *_exc_info: Any) -> bool:
        return False

    def post(
        self, url: str, headers: dict[str, str] | None = None, json: Any = None
    ) -> _FakeResponse:
        _FakeHttp.body = json
        return _FakeResponse(_FakeHttp.response)


def _reply(**message_fields: Any) -> dict[str, Any]:
    """构造上游 chat completions 响应（默认 content 为空串，与纯工具调用轮次一致）。"""
    message = {"content": "", **message_fields}
    return {
        "model": "Qwen4-35B-A3B",
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        "choices": [{"message": message}],
    }


def _settings() -> dict[str, Any]:
    return {
        "enabled": True,
        "endpoint": ENDPOINT,
        "api_key": "sk-test",
        "model": "Qwen4-35B-A3B",
        "temperature": 0.2,
        "timeout": 5,
    }


@pytest.fixture(autouse=True)
def _llm_link(monkeypatch):
    """把 LLM 链路打通到假 httpx（出口门禁本身另有独立用例：test_llm_egress.py）。"""
    _FakeHttp.body = None
    _FakeHttp.response = {}
    monkeypatch.setenv("OPENSCA_LLM_EGRESS", "allow")
    monkeypatch.setattr(gateway, "llm_settings", _settings)
    monkeypatch.setattr("httpx.Client", _FakeHttp)


def _chat(payload: dict[str, Any]) -> dict[str, Any]:
    return copilot_chat(payload, actor="tester")


# ── 1. 请求体：不传工具时逐字节一致 / 传了就是透传 ──────────────────────


class TestRequestBody:
    def test_不传工具时请求体与改造前一致(self):
        """回归闸：旧的文本协议链路不会被新字段污染。"""
        _FakeHttp.respond(_reply(content="你好，有什么可以帮你？"))

        result = _chat({"messages": [{"role": "user", "content": "你好"}]})

        assert _FakeHttp.body == {
            "model": "Qwen4-35B-A3B",
            "messages": [{"role": "user", "content": "你好"}],
            "temperature": 0.2,
            "stream": False,
        }
        assert result == {
            "answer": "你好，有什么可以帮你？",
            "model": "Qwen4-35B-A3B",
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            "toolCalls": [],
        }

    def test_工具定义与tool_choice透传到请求体(self):
        _FakeHttp.respond(_reply(**PURE_TOOL_CALL_MESSAGE))

        _chat(
            {
                "messages": [{"role": "user", "content": "55 号项目有几条高危？"}],
                "tools": [STATS_TOOL],
                "tool_choice": "auto",
            }
        )

        assert _FakeHttp.body["tools"] == [STATS_TOOL]
        assert _FakeHttp.body["tool_choice"] == "auto"

    def test_未提供tool_choice时请求体不含该字段(self):
        _FakeHttp.respond(_reply(content="好的"))

        _chat({"messages": [{"role": "user", "content": "你好"}], "tools": [STATS_TOOL]})

        assert "tool_choice" not in _FakeHttp.body
        assert _FakeHttp.body["tools"] == [STATS_TOOL]

    def test_工具名不符合OpenAI规范时明确400(self):
        """点号必须在 Spring 侧换成下划线；这里 fail-fast，避免上游 400 变成含糊的 502。"""
        bad = {
            "type": "function",
            "function": {"name": "findings.stats", "parameters": {"type": "object"}},
        }
        _FakeHttp.respond(_reply(content="x"))

        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "hi"}], "tools": [bad]})

        assert ex.value.status_code == 400
        assert "findings.stats" in str(ex.value.detail)
        assert _FakeHttp.body is None, "参数不合法时不得发起上游请求"

    def test_只有tool_choice没有tools时被忽略(self):
        """孤立的 tool_choice 没有意义：忽略而不是把非法组合发给上游（也别 400 掉整轮）。"""
        _FakeHttp.respond(_reply(content="好的"))

        _chat({"messages": [{"role": "user", "content": "hi"}], "tool_choice": "auto"})

        assert "tool_choice" not in _FakeHttp.body
        assert "tools" not in _FakeHttp.body

    def test_空tools数组等同未提供(self):
        """调用方开关关闭时可能传空数组：按"没有工具"处理，且不放宽消息角色白名单。"""
        _FakeHttp.respond(_reply(content="好的"))

        _chat({"messages": [{"role": "user", "content": "hi"}], "tools": []})

        assert "tools" not in _FakeHttp.body

        with pytest.raises(HTTPException) as ex:
            _chat(
                {
                    "messages": [{"role": "tool", "tool_call_id": "call_1", "content": "{}"}],
                    "tools": [],
                }
            )
        assert ex.value.status_code == 400
        assert "不支持的消息角色" in str(ex.value.detail)

    def test_过大的工具定义被拒(self):
        huge = {
            "type": "function",
            "function": {
                "name": "huge_tool",
                "description": "x" * (gateway.MAX_TOOLS_CHARS + 1),
                "parameters": {"type": "object"},
            },
        }
        _FakeHttp.respond(_reply(content="x"))

        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "hi"}], "tools": [huge]})

        assert ex.value.status_code == 400
        assert _FakeHttp.body is None


# ── 2. 响应：tool_calls 解析成 toolCalls ──────────────────────────────


class TestToolCallsResponse:
    def test_解析tool_calls并原样保留arguments字符串(self):
        _FakeHttp.respond(_reply(**PURE_TOOL_CALL_MESSAGE))

        result = _chat(
            {
                "messages": [{"role": "user", "content": "55 号项目有几条高危？"}],
                "tools": [STATS_TOOL],
                "tool_choice": "auto",
            }
        )

        assert result["toolCalls"] == [
            {
                "id": "call_5b0e",
                "name": "findings_stats",
                "arguments": '{"projectId": 55, "severity": "high"}',
            }
        ]
        # arguments 必须是**字符串**，由 Spring 解析；不能在这里变成对象
        assert isinstance(result["toolCalls"][0]["arguments"], str)
        assert result["answer"] == ""

    def test_没有tool_calls时返回空数组(self):
        _FakeHttp.respond(_reply(content="这是纯文本回答"))

        result = _chat({"messages": [{"role": "user", "content": "hi"}]})

        assert result["toolCalls"] == []
        assert result["answer"] == "这是纯文本回答"

    def test_多个tool_calls按顺序返回(self):
        second = {
            "id": "call_0042",
            "type": "function",
            "function": {"name": "projects_search", "arguments": '{"keyword":"log4j"}'},
        }
        _FakeHttp.respond(_reply(content="", tool_calls=[WIRE_TOOL_CALL, second]))

        result = _chat({"messages": [{"role": "user", "content": "查"}], "tools": [STATS_TOOL]})

        assert [c["name"] for c in result["toolCalls"]] == ["findings_stats", "projects_search"]
        assert [c["arguments"] for c in result["toolCalls"]] == [
            '{"projectId": 55, "severity": "high"}',
            '{"keyword":"log4j"}',
        ]

    def test_畸形tool_call条目被丢弃不影响整轮(self):
        """上游偶发坏条目：丢掉它，不要把整轮判成"无法解析"。"""
        _FakeHttp.respond(
            _reply(
                content="",
                tool_calls=[
                    {"id": "call_1"},  # 缺 function
                    "不是对象",
                    WIRE_TOOL_CALL,
                ],
            )
        )

        result = _chat({"messages": [{"role": "user", "content": "hi"}]})

        assert result["toolCalls"] == [
            {
                "id": "call_5b0e",
                "name": "findings_stats",
                "arguments": '{"projectId": 55, "severity": "high"}',
            }
        ]


# ── 3. 空回答语义：纯工具调用轮次不能被判成错误 ─────────────────────


class TestEmptyAnswer:
    def test_空content但有tool_calls时不报502(self):
        _FakeHttp.respond(_reply(**PURE_TOOL_CALL_MESSAGE))

        result = _chat({"messages": [{"role": "user", "content": "hi"}], "tools": [STATS_TOOL]})

        assert result["answer"] == ""
        assert result["toolCalls"], "纯工具调用轮次必须正常返回 toolCalls"

    def test_纯空白的content但有tool_calls时也不报502(self):
        _FakeHttp.respond(_reply(content="   \n ", tool_calls=[WIRE_TOOL_CALL]))

        result = _chat({"messages": [{"role": "user", "content": "hi"}], "tools": [STATS_TOOL]})

        assert result["toolCalls"]

    def test_空content且无tool_calls仍502(self):
        _FakeHttp.respond(_reply(content=""))

        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "hi"}]})

        assert ex.value.status_code == 502
        assert "空回答" in str(ex.value.detail)

    def test_空白content且无tool_calls仍502(self):
        _FakeHttp.respond(_reply(content="  \n\t "))

        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "hi"}]})

        assert ex.value.status_code == 502
        assert "空回答" in str(ex.value.detail)


# ── 4. 消息清洗：放行标准回灌形态，但不拆掉既有闸门 ─────────────────


class TestMessageCleaning:
    def test_标准多轮回灌形态被完整保留(self):
        """assistant.tool_calls + role:"tool" 的结果回灌是标准 OpenAI 形态。"""
        messages = [
            {"role": "system", "content": "系统提示"},
            {"role": "user", "content": "55 号项目有几条高危？"},
            {"role": "assistant", "content": "", "tool_calls": [WIRE_TOOL_CALL]},
            {
                "role": "tool",
                "tool_call_id": "call_5b0e",
                "name": "findings_stats",
                "content": '{"total": 7}',
            },
        ]

        cleaned = gateway.validate_messages(
            messages,
            max_messages=MAX_MESSAGES,
            max_message_chars=MAX_MESSAGE_CHARS,
            structured_tools=True,
        )

        assert [m["role"] for m in cleaned] == ["system", "user", "assistant", "tool"]
        assistant = cleaned[2]
        assert assistant["content"] == ""
        assert assistant["tool_calls"] == [WIRE_TOOL_CALL]
        tool_message = cleaned[3]
        assert tool_message["tool_call_id"] == "call_5b0e"
        assert tool_message["name"] == "findings_stats"
        assert tool_message["content"] == '{"total": 7}'

    def test_未传工具时role_tool仍被拒(self):
        """回归闸：不开工具时不放宽角色白名单（与改造前完全一致）。"""
        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "tool", "content": "越权角色"}]})

        assert ex.value.status_code == 400
        assert "不支持的消息角色" in str(ex.value.detail)

    def test_未传工具时assistant上的tool_calls被剥掉(self):
        """清洗仍按角色字段白名单重建，不会把未知字段原样转给上游。"""
        cleaned = gateway.validate_messages(
            [
                {
                    "role": "assistant",
                    "content": "文本协议回答",
                    "tool_calls": [WIRE_TOOL_CALL],
                    "越权字段": "x",
                }
            ],
            max_messages=MAX_MESSAGES,
            max_message_chars=MAX_MESSAGE_CHARS,
        )

        assert cleaned == [{"role": "assistant", "content": "文本协议回答"}]

    def test_角色不需要的附加字段被丢弃(self):
        cleaned = gateway.validate_messages(
            [
                {"role": "user", "content": "hi", "tool_call_id": "call_x"},
                {"role": "assistant", "content": "", "tool_calls": [WIRE_TOOL_CALL]},
                {"role": "tool", "tool_call_id": "call_5b0e", "content": '{"a": 1}', "越权": 1},
            ],
            max_messages=MAX_MESSAGES,
            max_message_chars=MAX_MESSAGE_CHARS,
            structured_tools=True,
        )

        assert "tool_call_id" not in cleaned[0]
        assert "越权" not in cleaned[2]

    def test_role_tool缺少tool_call_id时400(self):
        with pytest.raises(HTTPException) as ex:
            _chat(
                {
                    "messages": [
                        {"role": "assistant", "content": "", "tool_calls": [WIRE_TOOL_CALL]},
                        {"role": "tool", "content": '{"total": 7}'},
                    ],
                    "tools": [STATS_TOOL],
                }
            )

        assert ex.value.status_code == 400
        assert "tool_call_id" in str(ex.value.detail)

    def test_长度上限仍然生效(self):
        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "x" * (MAX_MESSAGE_CHARS + 1)}]})

        assert ex.value.status_code == 400
        assert "过长" in str(ex.value.detail)
        assert _FakeHttp.body is None

    def test_工具参数字符串不能绕过长度上限(self):
        """否则把大段数据塞进 tool_calls[].function.arguments 就能绕过单条上限。"""
        fat_call = {
            "id": "call_fat",
            "type": "function",
            "function": {"name": "findings_stats", "arguments": "x" * MAX_MESSAGE_CHARS},
        }
        _FakeHttp.respond(_reply(content="x"))

        with pytest.raises(HTTPException) as ex:
            _chat(
                {
                    "messages": [{"role": "assistant", "content": "", "tool_calls": [fat_call]}],
                    "tools": [STATS_TOOL],
                }
            )

        assert ex.value.status_code == 400
        assert "过长" in str(ex.value.detail)
        assert _FakeHttp.body is None

    def test_仍要求至少一条有效消息(self):
        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "   "}]})

        assert ex.value.status_code == 400
        assert "消息内容为空" in str(ex.value.detail)

    def test_条数上限仍然生效(self):
        messages = [{"role": "user", "content": f"第 {i} 条"} for i in range(MAX_MESSAGES + 1)]

        with pytest.raises(HTTPException) as ex:
            _chat({"messages": messages})

        assert ex.value.status_code == 400
        assert "对话轮次过多" in str(ex.value.detail)


# ── 5. 边界不被工具调用放宽 ─────────────────────────────────────────


class TestBoundariesKept:
    def test_工具调用不放宽出口门禁(self, monkeypatch):
        monkeypatch.delenv("OPENSCA_LLM_EGRESS", raising=False)
        monkeypatch.delenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", raising=False)
        _FakeHttp.respond(_reply(**PURE_TOOL_CALL_MESSAGE))

        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "hi"}], "tools": [STATS_TOOL]})

        assert ex.value.status_code == 503
        assert "出口" in str(ex.value.detail)
        assert _FakeHttp.body is None

    def test_未启用大模型仍503(self, monkeypatch):
        monkeypatch.setattr(
            gateway,
            "llm_settings",
            lambda: {
                "enabled": False,
                "endpoint": "",
                "api_key": "",
                "model": "",
                "temperature": 0.2,
                "timeout": 60,
            },
        )

        with pytest.raises(HTTPException) as ex:
            _chat({"messages": [{"role": "user", "content": "hi"}], "tools": [STATS_TOOL]})

        assert ex.value.status_code == 503

    def test_返回体不含对话原文之外的隐式状态(self):
        """网关只回传文本与工具调用，不执行任何工具（职责边界）。"""
        _FakeHttp.respond(_reply(**PURE_TOOL_CALL_MESSAGE))

        result = _chat({"messages": [{"role": "user", "content": "hi"}], "tools": [STATS_TOOL]})

        assert set(result) == {"answer", "model", "usage", "toolCalls"}
        # 工具调用的结果只能由 Java 侧执行后回灌，网关不得替调用方"执行"或伪造结果
        assert json.dumps(result, ensure_ascii=False).count("items") == 0
