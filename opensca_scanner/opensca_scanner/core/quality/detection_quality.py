#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检测质量自检（G-18/R-17）—— 包模块形态。

由 scripts/qa/detection_quality.py（薄 CLI 壳）与 Celery beat 周任务共同复用；
评估口径与输出说明见脚本头部注释。
""""""检测质量自检报告（G-18，T/CSAC 021「组件识别率/检测覆盖率自证」）。

为什么需要：向客户/测评方证明"工具检出能力"不能只靠演示——需要用**带标签的
基准数据集**定期跑一遍，给出可复核的指标。本脚本用平台已有的恶意包数据集
（datasets/malicious-package/*.json，label 1=恶意 0=正常）评估三层检测信号：

  1. libpack 恶意库直配（malicious_packages.json）
  2. typosquat 名称相似度（core/typosquat.check_name）
  3. 组合口径（任一信号命中即判恶意）

输出：precision / recall / F1 / 误报率（对正常样本）+ 未命中恶意样例清单
（用于补充情报库），落 JSON + Markdown。

用法（标准库）：
  python detection_quality.py                          # 用最新数据集 + 当前 libpack
  python detection_quality.py --dataset xx.json --libpack /opt/opensca/libpack/current
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

# 路径引导：仓库内运行时把 opensca_scanner 包目录加入 sys.path；
# 容器内（/app 已含包）或 /tmp 单文件分发时自动跳过（实测 /tmp 只有 1 层 parent）

from opensca_scanner.core.typosquat import check_name  # noqa: E402


def _find_dataset(explicit: str = "") -> Path:
    """数据集定位：显式路径 > OPENSCA_DATASET_DIR > 仓库相对路径逐层上探。

    包内与脚本形态的 __file__ 层级不同，固定 parents[N] 会踩空 —— 逐层上探最稳。
    """
    if explicit:
        return Path(explicit)
    import os

    candidates = []
    env_dir = os.environ.get("OPENSCA_DATASET_DIR")
    if env_dir:
        candidates.append(Path(env_dir) / "malicious-package")
    probe = Path(__file__).resolve()
    for _ in range(6):
        candidates.append(probe / "datasets" / "malicious-package")
        probe = probe.parent
    for cand in candidates:
        files = sorted(cand.glob("real-dataset-*.json"), reverse=True)
        if files:
            return files[0]
    raise FileNotFoundError("未找到数据集：datasets/malicious-package/real-dataset-*.json（可用 OPENSCA_DATASET_DIR 指定）")


def _libpack_root(explicit: str) -> str:
    if explicit:
        return explicit
    import os

    return os.environ.get("OPENSCA_LIBPACK_ROOT", "")


def _signals(name: str, eco: str, libpack_root: str) -> dict[str, Any]:
    """对单个包名跑全部检测信号，返回证据。"""
    out: dict[str, Any] = {"name": name, "ecosystem": eco}
    mp = Path(libpack_root) / "platform" / "malicious_packages.json" if libpack_root else None
    if mp and mp.exists():
        try:
            rows = json.loads(mp.read_text(encoding="utf-8"))
            hit = next(
                (r for r in rows if isinstance(r, dict) and (r.get("name") or "").lower() == name.lower()),
                None,
            )
            out["malicious_db"] = bool(hit)
            if hit:
                out["malicious_db_type"] = hit.get("type")
        except (OSError, ValueError):
            out["malicious_db"] = False
    else:
        out["malicious_db"] = False
    typo = check_name(name, eco, libpack_root=libpack_root, max_distance=2)
    out["typosquat"] = bool(typo)
    if typo:
        out["typosquat_signal"] = typo.get("signal")
        out["similar_to"] = typo.get("similar_to")
    out["any_signal"] = bool(out.get("malicious_db") or out.get("typosquat"))
    return out


def evaluate(dataset_path: Path, libpack_root: str, max_distance: int = 2) -> dict[str, Any]:
    doc = json.loads(dataset_path.read_text(encoding="utf-8"))
    samples = doc.get("samples") or []
    tp = fp = tn = fn = 0
    missed_malicious: list[dict[str, Any]] = []
    false_positives: list[dict[str, Any]] = []
    per_signal = {"malicious_db_hits": 0, "typosquat_hits": 0}
    for s in samples:
        if not isinstance(s, dict):
            continue
        name = str(s.get("name") or "")
        eco = str(s.get("ecosystem") or "")
        label = int(s.get("label", -1))
        ev = _signals(name, eco, libpack_root)
        per_signal["malicious_db_hits"] += 1 if ev.get("malicious_db") else 0
        per_signal["typosquat_hits"] += 1 if ev.get("typosquat") else 0
        predicted = ev["any_signal"]
        if label == 1 and predicted:
            tp += 1
        elif label == 1 and not predicted:
            fn += 1
            if len(missed_malicious) < 30:
                missed_malicious.append({"name": name, "ecosystem": eco, "osv_id": s.get("osv_id", "")})
        elif label == 0 and predicted:
            fp += 1
            if len(false_positives) < 30:
                false_positives.append({"name": name, "ecosystem": eco, "evidence": ev})
        elif label == 0 and not predicted:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "dataset": str(dataset_path),
        "dataset_meta": doc.get("meta", {}),
        "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "counts": {"total": len(samples), "tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
        },
        "per_signal_hits": per_signal,
        "missed_malicious_samples": missed_malicious,
        "false_positive_samples": false_positives,
    }


def to_markdown(r: dict[str, Any]) -> str:
    m = r["metrics"]
    c = r["counts"]
    lines = [
        "# 恶意包检测质量自检报告（G-18）",
        "",
        f"- 数据集：`{r['dataset']}`（评估时间 {r['evaluated_at']}）",
        f"- 样本：{c['total']}（TP {c['tp']} / FP {c['fp']} / TN {c['tn']} / FN {c['fn']}）",
        f"- **Precision {m['precision']} ｜ Recall {m['recall']} ｜ F1 {m['f1']} ｜ 误报率 {m['false_positive_rate']}**",
        f"- 信号命中：恶意库直配 {r['per_signal_hits']['malicious_db_hits']} 次；typosquat 相似度 {r['per_signal_hits']['typosquat_hits']} 次",
        "",
        "## 未命中的恶意样例（补库线索，Top 30）",
        "",
        "| 包名 | 生态 | OSV |",
        "|---|---|---|",
    ]
    for s in r["missed_malicious_samples"]:
        lines.append(f"| {s['name']} | {s['ecosystem']} | {s.get('osv_id', '')} |")
    lines += ["", "## 误报样例（按证据复核，Top 30）", "", "| 包名 | 生态 | 证据 |", "|---|---|---|"]
    for s in r["false_positive_samples"]:
        ev = s.get("evidence", {})
        lines.append(f"| {s['name']} | {s['ecosystem']} | {ev.get('typosquat_signal', '')}:{ev.get('similar_to', '')} |")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="恶意包检测质量自检（G-18）")
    ap.add_argument("--dataset", default="", help="数据集 JSON 路径（缺省取最新）")
    ap.add_argument("--libpack", default="", help="libpack 根目录（缺省 OPENSCA_LIBPACK_ROOT）")
    ap.add_argument("--max-distance", type=int, default=2)
    ap.add_argument("--out", default="detection-quality", help="输出目录")
    args = ap.parse_args()

    dataset = _find_dataset(args.dataset)
    root = _libpack_root(args.libpack)
    report = evaluate(dataset, root, args.max_distance)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "detection-quality.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    md = to_markdown(report)
    (out_dir / "detection-quality.md").write_text(md, encoding="utf-8")

    print(md)
    print(f"\n[输出] {out_dir / 'detection-quality.json'} / .md")
    return 0


