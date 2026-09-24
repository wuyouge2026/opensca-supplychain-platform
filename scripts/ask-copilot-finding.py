#!/usr/bin/env python3
"""用真实接口问一次 AI 助手，检查它对某条风险的回答（人工核对用）。

为什么单独写它：`scripts/eval-copilot-qa.py` 跑的是黄金用例集；本脚本用于**针对某个具体
finding（例如用户反馈的那条）做单点核对**——把助手的回答与「平台口径里到底有什么」对照，
判断"数据不足"是平台的锅还是回答的锅。

用法：
    python scripts/ask-copilot-finding.py 555
"""

from __future__ import annotations

import json
import sys
from importlib import util
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
spec = util.spec_from_file_location("ev", SCRIPTS / "eval-copilot-qa.py")
ev = util.module_from_spec(spec)
spec.loader.exec_module(ev)


def main() -> int:
    if len(sys.argv) < 2:
        print("用法: python scripts/ask-copilot-finding.py <findingId>", file=sys.stderr)
        return 2
    finding_id = sys.argv[1]

    api = ev.Api("http://127.0.0.1")
    if ev.login(api, ev.load_env()) != ev.EXIT_OK:
        return ev.EXIT_PRECONDITION

    status, finding = api.get(f"/api/findings/{finding_id}")
    if status != 200 or not isinstance(finding, dict):
        print(f"取风险失败 HTTP {status}", file=sys.stderr)
        return 1
    extra = (finding.get("rawJson") or {}).get("extra_data") or {}
    print("=== 平台侧事实（raw_json.extra_data 关键字段） ===")
    for key in ("source", "fixed_version", "is_called", "pkg_path", "reachability"):
        print(f"  {key}: {extra.get(key, '（无该字段）')!r}")
    print(f"  标题: {str(finding.get('title'))[:110]}")

    body = {
        "page": f"/risks/{finding_id}",
        "resourceType": "finding",
        "resourceId": finding_id,
        "conversationId": None,
        "question": "这条风险应该升级到哪个版本？如果平台没有修复版本，请说明依据。",
    }
    status, response = api.post("/api/ai/copilot/chat", body)
    if status != 200 or not isinstance(response, dict):
        print(f"提问失败 HTTP {status}: {response}", file=sys.stderr)
        return 1

    print("\n=== 助手回答 ===")
    print(response.get("answer", ""))
    print("\n=== 工具调用 ===")
    print(json.dumps(response.get("toolCalls") or [], ensure_ascii=False))
    print(f"\n知识库版本：{response.get('model', '')} / 依据摘要：{response.get('contextSummary')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
