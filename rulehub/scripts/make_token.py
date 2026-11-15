#!/usr/bin/env python3
"""生成强随机 Token（部署/轮换用）。

用法：
  python scripts/make_token.py            # 输出 1 个 Token
  python scripts/make_token.py --count 2  # 输出 2 个（如 admin + reader 各一）
"""
from __future__ import annotations

import argparse
import secrets


def main() -> None:
    parser = argparse.ArgumentParser(description="生成 RuleHub 强随机 Token")
    parser.add_argument("--count", type=int, default=1, help="生成数量（默认 1）")
    args = parser.parse_args()
    for _ in range(max(1, args.count)):
        print(secrets.token_urlsafe(24))


if __name__ == "__main__":
    main()
