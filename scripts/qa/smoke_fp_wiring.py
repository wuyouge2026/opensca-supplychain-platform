#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D11 接入链路冒烟：训练→保存→检测器加载→接口返回 source=ml→撤回。

重要：本脚本**只是链路冒烟**，用当前 23 条标注（远低于 200 条门禁）训练一个临时模型，
验证「模型文件存在时接口会真的用模型」；验证完立即删除模型文件，恢复「规则兜底 + 显式降级」的
诚实状态。正式启用必须走 `fp_model_pipeline.py --train`（带数据充分性与 F1 门禁）。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]                     # opensca/
MODEL = REPO / "opensca_scanner" / "opensca_scanner" / "core" / "nlp" / "models" / "fp_detector.pkl"

sys.path.insert(0, str(HERE))
from run_functional import SPRING, http, jload, USER, PWD  # noqa: E402


def ask_model(tok):
    st, _, body, ms = http("POST", f"{SPRING}/api/ai/findings/1275/suggestion", tok,
                           headers={"X-Forwarded-For": "10.97.0.1"}, timeout=240)
    data = jload(body) or {}
    sug = data.get("suggestion") or {}
    return st, sug.get("source"), data.get("degraded"), data.get("model_version"), str(data.get("reason"))[:80], ms


def main():
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")

    print("=== 0) 训练前（应为 rule 兜底 + 已显式降级）===")
    print("   ", ask_model(tok)[:5])

    # 1) 用现有 23 条标注训练一个临时模型并保存到检测器默认路径
    sys.path.insert(0, str(REPO / "opensca_scanner"))
    from opensca_scanner.core.nlp.false_positive_detector import FalsePositiveDetector  # noqa: E402
    sys.path.insert(0, str(HERE))
    from fp_model_pipeline import collect_samples  # noqa: E402

    samples = collect_samples()
    findings = [s["finding"] for s in samples]
    labels = [s["label"] for s in samples]
    det = FalsePositiveDetector()
    det.train(findings, labels)
    saved = det.save_model(str(MODEL))
    print(f"\n=== 1) 冒烟模型已保存（仅验证链路，非正式启用）-> {saved}")

    try:
        print("=== 2) 训练后（应变为 source=ml，不再降级）===")
        print("   ", ask_model(tok)[:5])
    finally:
        # 3) 撤回：删除模型与校验文件，恢复诚实状态
        removed = []
        for p in (MODEL, Path(str(MODEL) + ".sha256")):
            if p.exists():
                p.unlink()
                removed.append(p.name)
        print(f"\n=== 3) 已撤回冒烟模型：{removed}")
        print("=== 4) 撤回后（应回到 rule 兜底 + 显式降级）===")
        print("   ", ask_model(tok)[:5])


if __name__ == "__main__":
    main()
