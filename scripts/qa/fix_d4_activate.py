#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D4 修复与验证：激活最新微调产物 → 启用 AI → 用建议接口验证判定来源。

判定逻辑：
  - 激活后 /api/system/ai-config 的 ai_model_path 应指向产物目录；
  - 若 ai_enabled 仍为 false，则通过 PUT /api/system/ai-config 开启；
  - 重新请求 POST /api/ai/findings/{id}/suggestion，期望 source/model_version 不再是 rule-baseline。
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import SPRING, http, jload, USER, PWD  # noqa: E402

H = {"X-Forwarded-For": "10.80.0.1"}


def cfg(tok):
    st, _, body, _ = http("GET", f"{SPRING}/api/system/ai-config", tok, headers=H)
    return jload(body) or {}


def main():
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")
    st, _, body, _ = http("GET", f"{SPRING}/api/system/models/artifacts", tok, headers=H)
    arts = jload(body) or []
    latest = arts[0]["version"] if arts else None
    print("最新产物:", latest)
    print("激活前 ai-config:", json.dumps(cfg(tok), ensure_ascii=False))

    st, _, body, _ = http("POST", f"{SPRING}/api/system/models/artifacts/{latest}/activate", tok,
                          body={}, headers=H, timeout=180)
    print(f"\n激活 HTTP {st} ->", body.decode("utf-8", "replace")[:400])
    print("激活后 ai-config:", json.dumps(cfg(tok), ensure_ascii=False))

    current = cfg(tok)
    if not current.get("ai_enabled"):
        payload = dict(current)
        payload["ai_enabled"] = True
        st, _, body, _ = http("PUT", f"{SPRING}/api/system/ai-config", tok, body=payload, headers=H, timeout=120)
        print(f"\n启用 AI HTTP {st} ->", body.decode("utf-8", "replace")[:300])
    print("最终 ai-config:", json.dumps(cfg(tok), ensure_ascii=False))

    st, _, body, _ = http("GET", f"{SPRING}/api/scans", tok, headers=H)
    scans = jload(body) or []
    fid = 1275
    st, _, body, ms = http("POST", f"{SPRING}/api/ai/findings/{fid}/suggestion", tok, headers=H, timeout=240)
    print(f"\n建议接口 HTTP {st} ({ms:.0f}ms):", body.decode("utf-8", "replace")[:500])


if __name__ == "__main__":
    main()
