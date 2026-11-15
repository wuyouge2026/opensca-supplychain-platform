#!/usr/bin/env python3
"""部署前自检（preflight check）。

在目标机器上执行，验证部署条件是否满足：
  python scripts/preflight_check.py [--port 8300] [--data-dir ./data]

检查项：
1. Python 版本 >= 3.10
2. 必需依赖可导入（fastapi/uvicorn/python-multipart）；celery 为可选（缺失仅警告）
3. 服务端口未被占用
4. 数据目录可创建/可写
5. RULEHUB_TOKENS（若已设置）强度 >= 16 字符

全部通过输出 "PREFLIGHT OK"，否则以非零码退出并给出修复建议。
"""
from __future__ import annotations

import argparse
import importlib
import os
import socket
import sys
from pathlib import Path

FAILURES: list[str] = []
WARNINGS: list[str] = []


def check(cond: bool, ok_msg: str, fail_msg: str) -> None:
    if cond:
        print(f"  [OK]   {ok_msg}")
    else:
        print(f"  [FAIL] {fail_msg}")
        FAILURES.append(fail_msg)


def warn(cond: bool, warn_msg: str) -> None:
    if not cond:
        print(f"  [WARN] {warn_msg}")
        WARNINGS.append(warn_msg)


def main() -> int:
    parser = argparse.ArgumentParser(description="RuleHub 部署前自检")
    parser.add_argument("--port", type=int,
                        default=int(os.getenv("RULEHUB_PORT", "8300")))
    parser.add_argument("--data-dir", default=os.getenv("RULEHUB_DATA_DIR", "./data"))
    args = parser.parse_args()

    print("== RuleHub 部署前自检 ==")

    print("[1/5] Python 版本")
    check(sys.version_info >= (3, 10),
          f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
          f"Python 版本过低: {sys.version}（需要 >= 3.10）")

    print("[2/5] 依赖")
    for mod in ("fastapi", "uvicorn", "multipart"):
        try:
            importlib.import_module(mod)
            check(True, f"{mod} 可用", f"{mod} 缺失（pip install -r requirements.txt）")
        except ImportError:
            check(False, "", f"{mod} 缺失（pip install -r requirements.txt）")
    try:
        importlib.import_module("celery")
        print("  [OK]   celery 可用（支持 RULEHUB_BROKER_URL worker 模式）")
    except ImportError:
        print("  [WARN] celery 未安装（仅影响可选的 worker 模式）")
        WARNINGS.append("celery 未安装")

    print(f"[3/5] 端口 {args.port}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        busy = s.connect_ex(("127.0.0.1", args.port)) == 0
    check(not busy, f"端口 {args.port} 可用", f"端口 {args.port} 已被占用，请更换 RULEHUB_PORT")

    print(f"[4/5] 数据目录 {args.data_dir}")
    try:
        data_dir = Path(args.data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        probe = data_dir / ".preflight-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        check(True, "数据目录可写", "数据目录不可写")
    except OSError as exc:
        check(False, "", f"数据目录创建/写入失败: {exc}")

    print("[5/5] Token 配置")
    tokens = os.getenv("RULEHUB_TOKENS", "")
    if tokens:
        for pair in tokens.split(","):
            pair = pair.strip()
            if not pair or ":" not in pair:
                continue
            name, _, tok = pair.partition(":")
            warn(len(tok.strip()) >= 16,
                 f"角色 {name.strip()} 的 Token 长度不足 16 字符，建议用 scripts/make_token.py 轮换")
        print(f"  [OK]   RULEHUB_TOKENS 已配置（{len(tokens.split(','))} 个）")
    else:
        print("  [WARN] RULEHUB_TOKENS 未配置：启动时将生成一次性随机 admin Token（仅本地试用）")
        WARNINGS.append("RULEHUB_TOKENS 未配置")

    print()
    if FAILURES:
        print(f"PREFLIGHT FAILED: {len(FAILURES)} 项未通过，请先修复上述 [FAIL] 项")
        return 1
    print(f"PREFLIGHT OK（{len(WARNINGS)} 项警告，可继续部署）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
