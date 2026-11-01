#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检测质量自检 CLI（G-18/R-17 薄壳）。实现见包模块 core.quality.detection_quality。

用法：
  python detection_quality.py                       # 最新数据集 + 当前 libpack
  python detection_quality.py --dataset xx.json --libpack /opt/opensca/libpack/current
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from opensca_scanner.core.quality import detection_quality as m  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="恶意包检测质量自检（G-18/R-17）")
    ap.add_argument("--dataset", default="", help="数据集 JSON 路径（缺省取最新）")
    ap.add_argument("--libpack", default="", help="libpack 根目录（缺省 OPENSCA_LIBPACK_ROOT）")
    ap.add_argument("--max-distance", type=int, default=2)
    ap.add_argument("--out", default="detection-quality", help="输出目录")
    args = ap.parse_args()

    dataset = m._find_dataset(args.dataset)
    root = Path(args.libpack) if args.libpack else m._libpack_root("")
    report = m.evaluate(dataset, root, args.max_distance)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "detection-quality.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    md = m.to_markdown(report)
    (out_dir / "detection-quality.md").write_text(md, encoding="utf-8")

    print(md)
    print(f"\n[输出] {out_dir}/detection-quality.json / .md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
