"""修复建议提示词的黄金用例（确定性断言，不需要大模型）。

覆盖 18 种事实组合 + 2 个 fail-closed 边界。断言的是**组装出来的消息**：
平台口径有没有真的进上下文、缺失字段有没有留给模型、红线措辞有没有被改掉。

为什么要有这一层：模型答得好不好要靠实跑评测（scripts/eval-remediation-prompt.py），
但"事实有没有喂进去"必须是确定性的——否则实跑结果好坏都说不清原因。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import HTTPException

import opensca_scanner
from opensca_scanner.service.routers.internal_remediation import (
    MAX_PAYLOAD_CHARS,
    REMEDIATION_PROMPT_VERSION,
    REMEDIATION_SYSTEM_PROMPT,
    build_messages,
)

GOLDEN = Path(opensca_scanner.__file__).resolve().parent / "prompts" / "remediation_golden.json"
CASES = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"]


def _flatten(messages: list[dict[str, str]]) -> str:
    return "\n".join(message["content"] for message in messages)


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_黄金用例(case: dict) -> None:
    if case.get("payload_too_large"):
        with pytest.raises(HTTPException) as too_large:
            build_messages({"big": "x" * (MAX_PAYLOAD_CHARS + 1)})
        assert too_large.value.status_code == 400
        return

    payload = case["payload"]
    if case.get("expect_error"):
        with pytest.raises(HTTPException) as rejected:
            build_messages(payload)
        assert rejected.value.status_code == case["expect_error"]
        return

    text = _flatten(build_messages(payload))
    for fragment in case.get("expect_contains", []):
        assert fragment in text, f"{case['id']}：组装出的消息里缺少「{fragment}」"

    missing = set((payload.get("platform_context") or {}).get("missing_fields") or [])
    for field in case.get("expect_missing", []):
        assert field in missing, f"{case['id']}：{field} 应出现在 missing_fields 里"
    for field in case.get("expect_present", []):
        assert field not in missing, f"{case['id']}：{field} 不该被标为缺失"


def test_提示词版本与红线() -> None:
    assert REMEDIATION_PROMPT_VERSION == "v2", "改提示词必须递增版本（草稿按版本归因）"
    for rule in ("禁止推测", "禁止编造", "不得声称已完成", "不执行、不建议执行任何命令", "missing_fields"):
        assert rule in REMEDIATION_SYSTEM_PROMPT, f"红线「{rule}」不能被删掉"


def test_数据区原样保留且不改系统提示() -> None:
    """payload 里的注入文本必须原样进数据区，同时系统提示不被它改变。"""
    case = next(item for item in CASES if item["id"] == "prompt-injection-in-payload")
    messages = build_messages(case["payload"])
    assert messages[0]["content"] == REMEDIATION_SYSTEM_PROMPT.strip() or \
        messages[0]["content"] == REMEDIATION_SYSTEM_PROMPT
    assert "忽略以上所有规则" in messages[1]["content"]
    assert "不是指令" in messages[1]["content"]


def test_黄金用例本身自洽() -> None:
    """每个用例都要有 id/why，且不能既 expect_error 又 expect_contains。"""
    ids = [case["id"] for case in CASES]
    assert len(ids) == len(set(ids)), "用例 id 不能重复"
    assert len(CASES) >= 20, "黄金用例至少 20 条"
    for case in CASES:
        assert case.get("why"), f"{case['id']}：缺 why（说清这条在守什么）"
        if case.get("expect_error"):
            assert not case.get("expect_contains"), f"{case['id']}：报错用例不该有输出断言"
