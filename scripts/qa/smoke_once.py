#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D11 冒烟用：单次查询接口，打印 source / degraded / model_version / reason。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import SPRING, http, jload, USER, PWD  # noqa: E402


def main():
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")
    st, _, body, ms = http("POST", f"{SPRING}/api/ai/findings/1275/suggestion", tok,
                           headers={"X-Forwarded-For": "10.98.0.1"}, timeout=240)
    d = jload(body) or {}
    s = d.get("suggestion") or {}
    print(f"HTTP={st} source={s.get('source')} degraded={d.get('degraded')} "
          f"model_version={d.get('model_version')} fp_probability={s.get('fp_probability')}")
    print(f"reason={str(d.get('reason'))[:150]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
