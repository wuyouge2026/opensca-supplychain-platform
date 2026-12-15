#!/usr/bin/env python3
"""离线部署包 scanner 副本的**校验与同步**。

## 为什么需要这个脚本

`docker/api-deploy/rootfs/app/opensca_scanner/` 是离线部署包用的 scanner 源码副本。
它与真实源码（`opensca_scanner/opensca_scanner/`）是**两份独立文件**——改了源码忘了同步，
离线包就会带着旧代码出厂。之前手工同步过几次，每次都靠"记得"：2026-12-14 一次性覆盖 27 个
并新增 140 个文件，就是长期漂移的结果。

## 用法

    # 只检查：有差异就退出码 1（适合放进 CI / 提 PR 前自查）
    python scripts/sync_offline_copy.py

    # 同步（只同步 .py，不碰 __pycache__ / 二进制资源）
    python scripts/sync_offline_copy.py --apply

## 边界

- 只同步 `.py` 文件。模板（templates/）、规则（rules/）等二进制/数据资源另有来源，不在此脚本范围。
- 永远排除 `__pycache__` 与 `*.pyc` —— 曾因把整个目录递归拷贝，把 23 个 `__pycache__` 带进了
  离线副本并误提交（2026-12-15 清理）。
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LIVE = REPO / "opensca_scanner" / "opensca_scanner"
OFFLINE = REPO / "docker" / "api-deploy" / "rootfs" / "app" / "opensca_scanner"


def diff() -> tuple[list[str], list[str], list[str]]:
    """返回 (仅实时源码有→需新增, 内容不同→需覆盖, 仅离线副本有→需清理)。"""
    live_files = {p.relative_to(LIVE): p for p in LIVE.rglob("*.py")}
    offline_files = {p.relative_to(OFFLINE): p for p in OFFLINE.rglob("*.py")}
    missing = sorted(str(k) for k in live_files if k not in offline_files)
    changed = sorted(
        str(k) for k, v in live_files.items()
        if k in offline_files and offline_files[k].read_bytes() != v.read_bytes()
    )
    extra = sorted(str(k) for k in offline_files if k not in live_files)
    return missing, changed, extra


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="执行同步（默认只检查）")
    args = parser.parse_args()

    missing, changed, extra = diff()
    total = len(missing) + len(changed)
    print(f"离线副本 vs 实时源码：需新增 {len(missing)}，需覆盖 {len(changed)}，仅副本有 {len(extra)}")
    for name in missing[:10]:
        print(f"  + {name}")
    for name in changed[:10]:
        print(f"  ~ {name}")
    if total > 10:
        print(f"  … 其余 {total - 10} 个")

    if not args.apply:
        if total:
            print("\n有差异。跑 `python scripts/sync_offline_copy.py --apply` 同步。")
            return 1
        print("\n一致。")
        return 0

    for name in missing + changed:
        src = LIVE / name
        dst = OFFLINE / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    print(f"\n已同步 {total} 个文件。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
