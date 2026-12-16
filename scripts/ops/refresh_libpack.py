#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""libpack 知识库刷新 CLI（G-03/R-05 薄壳）。

实现已迁移至包模块 ``opensca_scanner.core.intel.libpack_refresh``（与 Celery
beat 任务共用同一份实现）；本文件只保留命令行入口与参数解析。

源清单与 schema 说明见包模块 docstring，要点：
  eol        endoflife.date 逐产品      → platform/eol-db.json
  spdx       spdx.org 官方清单          → platform/license_db.json
  malicious  OSV 按生态批量 zip         → platform/malicious_packages.json
  kev        CISA KEV JSON feed         → platform/kev.json
  epss       FIRST EPSS 全量 CSV        → platform/epss-top.json
  activity   GitHub 种子仓库活跃度      → platform/activity-snapshot.json
  cnvuln     NVD CVE API v2 补库        → platform/cn_vuln_db.json + platform/vulndb.sqlite
  cn_vuln    本地导出合并（--merge-cnvuln，CNNVD/CNVD 无公开批量源）

用法：
  python refresh_libpack.py --out libpack-refresh-out
  python refresh_libpack.py --only kev epss --out out
  python refresh_libpack.py --only cnvuln --out out
  python refresh_libpack.py --target /opt/opensca/libpack/next
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from opensca_scanner.core.intel.libpack_refresh import run  # noqa: E402

EPSS_TOP_DEFAULT = 50000


def main() -> int:
    ap = argparse.ArgumentParser(description="libpack 知识库刷新 CLI")
    ap.add_argument("--out", default="libpack-refresh-out", help="输出目录")
    ap.add_argument(
        "--only", nargs="*",
        default=["eol", "spdx", "malicious", "kev", "epss", "activity"])
    ap.add_argument("--target", default="", help="直接写入的 libpack 根目录（挂载点）")
    ap.add_argument("--libpack-root", default="", help="读取既有库的根（合并保留中文描述用）")
    ap.add_argument("--merge-cnvuln", default="", help="本地 cn_vuln_db 导出文件（合并）")
    ap.add_argument("--epss-top", type=int, default=EPSS_TOP_DEFAULT)
    ap.add_argument("--max-malicious", type=int, default=0, help="0=不限制")
    ap.add_argument("--activity-max-repos", type=int, default=200,
                    help="活跃度快照最多抓取的仓库数（D-01；匿名配额 60/h，配 GITHUB_TOKEN 可加大）")
    ap.add_argument("--cnvuln-max-records", type=int, default=0,
                    help="cnvuln 阶段 NVD 拉取的记录数上限；0=全量（匿名档约 20 分钟）")
    args = ap.parse_args()

    out = Path(args.target) if args.target else Path(args.out)
    libpack_root = Path(args.libpack_root) if args.libpack_root else None
    merge = Path(args.merge_cnvuln) if args.merge_cnvuln else None
    results = run(out, set(args.only) or {"eol"}, libpack_root, merge,
                  args.epss_top, args.max_malicious, args.activity_max_repos,
                  cnvuln_build_db=("cnvuln" in set(args.only)),
                  cnvuln_max_records=args.cnvuln_max_records)
    return 0 if all(not str(v).startswith("FAIL") for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
