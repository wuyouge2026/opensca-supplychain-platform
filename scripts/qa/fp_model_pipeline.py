#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""误报检测模型的训练接入流水线（D11 根因）。

背景
====
风险详情页的「AI 建议」走的是**误报检测器**（`FalsePositiveDetector`：TF-IDF + LogisticRegression），
与扫描期的恶意包分类模型是两条链路。此前该端点恒用未训练的占位模型，返回恒定的 0.5
（缺陷 D11）。修复后端点会显式标注「规则兜底」，但要让「AI 判定」真正可用，必须接入**训练好的误报模型**。

本脚本负责「数据 → 模型」这一段，并**用数据充分性门禁阻止把无判别力的模型放上线**：

1. 从平台库导出标注样本（两类来源，均为人工作出的结论）：
   - 人工复核：`finding_review.status = FALSE_POSITIVE` → 标签 1（误报）；`CONFIRMED` → 0（真实）；
   - 复测结论：`finding_retest.result = FIXED` → 0（真实，已修复）；`STILL_PRESENT` → 0（真实，仍存在）。
2. 报告标注样本统计（按来源 / 按标签），让人一眼看出还差多少；
3. `--train` 时：分层切分留出集 → 训练 → 评估（accuracy/precision/recall/F1）→
   **仅当样本数 ≥ --min-samples 且留出集 F1 ≥ --min-f1 才写入模型文件**，否则拒绝启用并说明原因。

用法（默认只报告，不动模型）：
    python scripts/qa/fp_model_pipeline.py
    python scripts/qa/fp_model_pipeline.py --train
    python scripts/qa/fp_model_pipeline.py --train --min-samples 200 --min-f1 0.6

说明：模型默认写到 `opensca_scanner/core/nlp/models/fp_detector.pkl`（检测器内置默认路径，
`create_detector_from_config` 会优先使用平台下发的 `fp_model_path`，缺省时回落到该路径）。
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

MYSQL_CONTAINER = os.environ.get("OPENSCA_MYSQL_CONTAINER", "opensca-mysql")
MYSQL_DB = os.environ.get("OPENSCA_MYSQL_DB", "opensca")

REPO = Path(__file__).resolve().parents[2]          # opensca/
DEFAULT_MODEL_PATH = (REPO / "opensca_scanner" / "opensca_scanner" / "core" / "nlp" / "models"
                      / "fp_detector.pkl")


def mysql(sql: str) -> list[list[str]]:
    """通过容器内 mysql 执行查询，返回 TSV 行（避免在宿主机暴露口令）。"""
    proc = subprocess.run(
        ["docker", "exec", "-i", MYSQL_CONTAINER, "sh", "-c",
         f'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -B {MYSQL_DB}'],
        input=sql, capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"MySQL 查询失败: {proc.stderr.strip()[:300]}")
    return [line.split("\t") for line in proc.stdout.strip().splitlines() if line.strip()]


SAMPLE_SQL = """
SELECT 'review' AS src, f.id, f.title,
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.description')), '') AS description,
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.rule_id')), '') AS rule_id,
       f.severity, f.component_name,
       CASE WHEN r.status = 'FALSE_POSITIVE' THEN 1 ELSE 0 END AS label
  FROM finding f JOIN finding_review r ON r.finding_id = f.id
 WHERE r.status IN ('FALSE_POSITIVE', 'CONFIRMED')
UNION ALL
SELECT 'retest' AS src, f.id, f.title,
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.description')), '') AS description,
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(f.raw_json, '$.rule_id')), '') AS rule_id,
       f.severity, f.component_name,
       0 AS label
  FROM finding f JOIN finding_retest r ON r.finding_id = f.id
 WHERE r.result IN ('FIXED', 'STILL_PRESENT')
"""


def collect_samples() -> list[dict]:
    samples: list[dict] = []
    for row in mysql(SAMPLE_SQL):
        if len(row) < 8:
            continue
        src, fid, title, description, rule_id, severity, component, label = row[:8]
        samples.append({
            "src": src, "id": fid, "label": int(label),
            "finding": {
                "title": title, "description": description, "rule_id": rule_id,
                "severity": severity, "component_name": component,
            },
        })
    return samples


def main() -> int:
    parser = argparse.ArgumentParser(description="误报检测模型训练接入流水线")
    parser.add_argument("--train", action="store_true", help="执行训练（默认只报告数据现状）")
    parser.add_argument("--min-samples", type=int, default=200,
                        help="启用门禁：标注样本数下限（默认 200）")
    parser.add_argument("--min-f1", type=float, default=0.60,
                        help="启用门禁：留出集 F1 下限（默认 0.60）")
    parser.add_argument("--out", default=str(DEFAULT_MODEL_PATH), help="模型输出路径")
    args = parser.parse_args()

    try:
        samples = collect_samples()
    except Exception as exc:  # noqa: BLE001
        print(f"无法导出标注样本：{exc}")
        return 1

    by_label = {0: 0, 1: 0}
    by_src: dict[str, int] = {}
    for s in samples:
        by_label[s["label"]] = by_label.get(s["label"], 0) + 1
        by_src[s["src"]] = by_src.get(s["src"], 0) + 1

    print("=== 标注样本现状 ===")
    print(f"总计 {len(samples)} 条：真实(0)={by_label.get(0, 0)}，误报(1)={by_label.get(1, 0)}；"
          f"来源明细 {by_src}")
    print(f"启用门禁：样本 ≥ {args.min_samples} 且留出集 F1 ≥ {args.min_f1}")

    deficit_positive = max(0, args.min_samples - len(samples))
    if len(samples) < args.min_samples:
        print(f"\n[未启用] 标注样本不足：当前 {len(samples)} 条，还差 {deficit_positive} 条。")
        print("原因：样本量过小训练出的模型没有判别力（历史上正是这样出现过 F1≈0 的'假模型'），")
        print("      因此宁可保持『规则兜底 + 显式降级提示』，也不上线无判别力的模型。")
        print("补齐方式：在平台内对风险做人工复核（真实/误报）与复测，标注会随库累积，"
              "达到门禁后执行 `--train` 即可启用。")
        return 0

    if not args.train:
        print(f"\n[可训练] 样本已达标（{len(samples)} ≥ {args.min_samples}），执行 --train 生成并评估模型。")
        return 0

    # 延迟导入：只有真正训练时才需要 sklearn
    sys.path.insert(0, str(REPO / "opensca_scanner"))
    from opensca_scanner.core.nlp.false_positive_detector import FalsePositiveDetector  # noqa: E402

    findings = [s["finding"] for s in samples]
    labels = [s["label"] for s in samples]
    if len(set(labels)) < 2:
        print(f"\n[未启用] 标注只有单一类别（{set(labels)}），无法训练分类器。")
        return 0

    from sklearn.model_selection import train_test_split  # noqa: E402
    from sklearn.metrics import precision_recall_fscore_support, accuracy_score  # noqa: E402

    x_tr, x_te, y_tr, y_te = train_test_split(
        findings, labels, test_size=0.3, random_state=42, stratify=labels)
    detector = FalsePositiveDetector()
    detector.train(x_tr, y_tr)
    preds = [1 if detector.predict(f).get("fp_probability", 0) >= 0.5 else 0 for f in x_te]
    acc = accuracy_score(y_te, preds)
    p, r, f1, _ = precision_recall_fscore_support(y_te, preds, average="binary", zero_division=0)
    print(f"\n=== 留出集评估 === n={len(y_te)} accuracy={acc:.3f} precision={p:.3f} "
          f"recall={r:.3f} F1={f1:.3f}")

    if f1 < args.min_f1:
        print(f"[未启用] 留出集 F1={f1:.3f} < {args.min_f1}，模型判别力不足，不写入模型文件。")
        return 0

    path = detector.save_model(args.out)
    print(f"[已启用] 模型已写入 {path}（附 .sha256 校验文件）")
    print("提示：扫描器服务会按 `fp_model_path` 优先、否则回落到内置默认路径加载；"
          "重启容器后「AI 建议」将返回 source=ml。")
    meta = Path(str(path) + ".meta.json")
    meta.write_text(json.dumps({
        "samples": len(samples), "labels": by_label, "sources": by_src,
        "holdout": {"n": len(y_te), "accuracy": acc, "precision": p, "recall": r, "f1": f1},
        "min_samples_gate": args.min_samples, "min_f1_gate": args.min_f1,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"训练元数据：{meta}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
