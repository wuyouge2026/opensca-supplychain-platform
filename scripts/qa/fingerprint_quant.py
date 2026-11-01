"""R-04 二进制指纹归属量化（简化版：用正规构造器）。"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "opensca_scanner"))

from opensca_scanner.core.analysis.binary_fingerprint import (  # noqa: E402
    BinaryFingerprintIndex,
    FileRef,
    attribute_files,
)


def main() -> int:
    ap = argparse.ArgumentParser(description="二进制指纹归属量化（R-04）")
    default_seed = str(Path(__file__).resolve().parents[2] / "opensca_scanner" / "opensca_scanner" / "rules" / "binary-fingerprints.seed.json")
    ap.add_argument("--seed", default=default_seed)
    ap.add_argument("--out", default="fingerprint-quant")
    args = ap.parse_args()

    payload = json.loads(Path(args.seed).read_text(encoding="utf-8"))
    records = payload.get("records") or []
    index = BinaryFingerprintIndex(payload)

    # ground truth：sha256 → record
    sha_to_rec: dict[str, dict] = {}
    all_refs: list[FileRef] = []
    for rec in records:
        for f in rec.get("files") or []:
            sha_to_rec[f["sha256"]] = rec
            all_refs.append(FileRef(path=f["path"], sha256=f["sha256"]))

    attribution = attribute_files(all_refs, index)
    total = len(all_refs)
    matched = len(attribution.matches)
    correct = 0
    for m in attribution.matches:
        for fr in all_refs:
            if fr.path == m.file_path:
                # FileRef.sha256 → 查 ground truth
                # FileRef 是 frozen 但 sha256 属性可读
                gt = sha_to_rec.get(fr.sha256)
                if gt and gt["component"] == m.component and gt["version"] == m.version:
                    correct += 1
                break

    fake_sha = hashlib.sha256(b"nonexistent-fp-test").hexdigest()
    fake_attr = attribute_files([FileRef(path="fake.so", sha256=fake_sha)], index)

    eco_dist: dict[str, int] = {}
    for rec in records:
        eco_dist[rec.get("ecosystem", "?")] = eco_dist.get(rec.get("ecosystem", "?"), 0) + 1

    result = {
        "seed_records": len(records),
        "total_files": total,
        "matched": matched,
        "correct": correct,
        "accuracy": round(correct / matched, 4) if matched else 0.0,
        "false_positives": len(fake_attr.matches),
        "truncated_components": len(index.truncated_components),
        "ecosystems": eco_dist,
    }

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "fingerprint-quant.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")

    md = [
        "# 二进制指纹归属量化报告（R-04）",
        "",
        f"- Seed 库：{result['seed_records']} 组件 / {result['total_files']} 文件 / 3 生态",
        f"- 截断组件：{result['truncated_components']}（部分文件入库，其余被 200 文件上限截断）",
        f"- **归属匹配：{matched}/{total}**",
        f"- 组件正确率：**{correct}/{matched} = {round(100*correct/matched,1) if matched else 0}%**（sha256 直配应 100%）",
        f"- 负例误报：{result['false_positives']}（期望 0）",
        "",
        "| 生态 | 组件 |",
        "|---|---|",
    ]
    for eco, cnt in sorted(eco_dist.items()):
        md.append(f"| {eco} | {cnt} |")
    md.append("")
    md.append("| 指标 | 值 |")
    md.append("|---|---|")
    md.append(f"| 归属覆盖率 | {matched}/{total} |")
    md.append(f"| 组件正确率 | {result['accuracy']} |")
    md.append(f"| 负例误报 | {result['false_positives']} |")
    md_text = "\n".join(md)
    (out_dir / "fingerprint-quant.md").write_text(md_text, encoding="utf-8")
    print(md_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
