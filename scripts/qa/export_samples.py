#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把标注样本导出为 fp-samples.json（供容器内训练；宿主侧只需 mysql 访问）。"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from fp_model_pipeline import collect_samples  # noqa: E402


def main():
    samples = collect_samples()
    (HERE / "fp-samples.json").write_text(json.dumps(samples, ensure_ascii=False), encoding="utf-8")
    labels = {}
    for s in samples:
        labels[s["label"]] = labels.get(s["label"], 0) + 1
    print(f"导出 {len(samples)} 条标注 -> fp-samples.json；按标签 {labels}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
