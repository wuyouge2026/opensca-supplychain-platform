#!/usr/bin/env python3
"""把指纹库打成 libpack 包（复用既有 apply 与版本可见性）。

**为什么必须走 libpack，而不是把库塞进镜像**：
1. 生产级指纹库是数据（数千组件、几十万文件哈希），体积会到几十 MB 级以上，
   跟版本走镜像意味着"每次数据更新都要发一次镜像"；
2. libpack 已经有**校验先行 + 原子切换 + 应用历史 + 版本可见性**这一整套（见
   `scripts/apply-libpack.sh` 与 `docs/offline-deployment-checklist.md §12`），
   复用它比自己再造一套"覆盖文件"要可靠得多；
3. 系统设置页能直接看到该库的声明版本/数据日期与磁盘实测值，数据是否到位一眼可见。

产出结构（与既有 libpack 完全一致，可直接被 apply-libpack.sh 校验与切换）：

    <out>/
      manifest.json
      platform/binary-fingerprints/binary-fingerprints.json

`manifest.json` 的 `components[]` 每项含 `{name, version, dataDate, path, sha256}`——
apply-libpack.sh 会按 `sha256` 逐条校验，LibpackService 会按 `version`/`dataDate` 展示。

用法：
    python scripts/pack_binary_fingerprints_libpack.py \
        --db artifacts/binary-fingerprints/binary-fingerprints.json \
        --out dist/libpack-binary-fingerprints --package-version 2026.09.20-1
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

# 复用采集器的契约自检：打包前必须先过同一套校验，避免"坏库被打成正式包"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib.util  # noqa: E402

_COLLECTOR = Path(__file__).resolve().parent / "collect_binary_fingerprints.py"
_spec = importlib.util.spec_from_file_location("collector_for_pack", _COLLECTOR)
assert _spec and _spec.loader
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

PACKAGE_NAME = "binary-fingerprints"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="把指纹库打成 libpack 包（manifest + 校验）")
    parser.add_argument("--db", required=True, help="指纹库 JSON（必须能过契约自检）")
    parser.add_argument("--out", required=True, help="libpack 包输出目录")
    parser.add_argument("--package-version", default="", help="包版本（如 2026.09.20-1；缺省用当天日期）")
    parser.add_argument("--min-records", type=int, default=50, help="少于该条数拒绝打包（防止把种子当生产库发）")
    args = parser.parse_args(argv)

    db_path = Path(args.db)
    if not db_path.exists():
        print(f"指纹库不存在: {db_path}", file=sys.stderr)
        return 2

    payload = json.loads(db_path.read_text(encoding="utf-8"))
    problems = collector.validate_payload(payload)
    if problems:
        print("指纹库未通过契约自检，拒绝打包：", file=sys.stderr)
        for problem in problems[:20]:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    records = payload["stats"]["records"]
    if records < args.min_records:
        print(
            f"记录数 {records} 少于下限 {args.min_records}：这看起来还是种子样本，不该作为生产库分发",
            file=sys.stderr,
        )
        return 1

    package_version = args.package_version or datetime.now(timezone.utc).strftime("%Y.%m.%d-1")
    data_date = str(payload.get("generatedAt", ""))[:10]
    out = Path(args.out)
    target_rel = f"platform/{PACKAGE_NAME}/{PACKAGE_NAME}.json"
    target = out / target_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(db_path, target)

    manifest = {
        "packageVersion": package_version,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": "pack_binary_fingerprints_libpack.py",
        "note": "二进制指纹库（L1 文件级哈希）。数据来源与版本见 components[].dataDate 与库内 provenance。",
        "components": [
            {
                "name": PACKAGE_NAME,
                "version": package_version,
                "dataDate": data_date,
                "path": target_rel,
                "sha256": sha256_file(target),
                "stats": payload["stats"],
            }
        ],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    size_mb = target.stat().st_size / 1048576
    print(f"libpack 包已生成：{out}")
    print(f"  清单条目: {target_rel}")
    print(f"  记录 {records} 条 / 指纹文件 {payload['stats']['files']} 个 / {size_mb:.1f}MB")
    print(f"  packageVersion={package_version} dataDate={data_date}")
    print(f"  sha256={manifest['components'][0]['sha256']}")
    print("\n内网落地（校验先行 + 原子切换，失败不落地）：")
    print(f"  scripts/apply-libpack.sh {out} --dry-run   # 先校验")
    print(f"  scripts/apply-libpack.sh {out}             # 再切换")
    print("扫描器读取优先级：OPENSCA_BINARY_FINGERPRINT_DB（libpack 路径）> 仓库内种子样本。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
