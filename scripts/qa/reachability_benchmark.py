#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R-01：DepReach 可达性基准运行器。

用 datasets/reachability-java/（带预期标签）评估可达性分析质量：
  - 对每个用例判定 reachable / unreachable / no_conclusion；
  - 与 manifest 比对给出收敛率；**no_conclusion 不计对错但必须显式出现**。

判定来源：DepReach 引擎输出（reachability.{case: {is_reachable}}）。
前置：JDK 17+ / Maven（引擎预处理需要）；depreach 模块（容器内已装）。

用法：python reachability_benchmark.py [--dataset datasets/reachability-java]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

# 路径引导：仓库内加 opensca_scanner 包目录；容器内（/app 已含包）或单文件分发时跳过
try:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "opensca_scanner"))
except IndexError:
    pass
if "/app" not in sys.path:
    sys.path.insert(0, "/app")

from opensca_scanner.core.engines.depreach_engine import DepReachEngine  # noqa: E402


def load_manifest(dataset: Path) -> dict[str, Any]:
    return json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))


def run_benchmark(dataset: Path, depreach_path: str = "") -> dict[str, Any]:
    manifest = load_manifest(dataset)
    app_dir = str(dataset / "app")
    cases = manifest.get("cases") or []

    engine = DepReachEngine(depreach_path=depreach_path)
    try:
        engine._import_depreach()
    except Exception as exc:  # noqa: BLE001 —— 引擎不可用时全部记 no_conclusion
        results = [
            {"case": c["id"], "expected": c["expected"], "conclusion": "no_conclusion",
             "reason": f"DepReach 不可用: {exc}"}
            for c in cases
        ]
        return _summarize(manifest, results, engine_ready=False)

    try:
        scan = engine.scan_enhanced(app_dir, detected_languages=["java"])
    except Exception as exc:  # noqa: BLE001
        results = [
            {"case": c["id"], "expected": c["expected"], "conclusion": "no_conclusion",
             "reason": f"扫描失败: {exc}"}
            for c in cases
        ]
        return _summarize(manifest, results, engine_ready=False)

    # DepReach 输出 → 按源文件聚结论
    per_source: dict[str, str] = {}
    for vuln in scan.get("vulnerabilities") or []:
        reachability = (vuln.get("reachability") or {})
        for key, info in reachability.items():
            if not isinstance(info, dict):
                continue
            src = str(info.get("source_file") or info.get("path") or "")
            if not src:
                continue
            is_reachable = bool(info.get("is_reachable"))
            # 多发现聚合：任一命中即 reachable（保守——可疑即标记）
            if per_source.get(src) != "reachable" and is_reachable:
                per_source[src] = "reachable"
            elif src not in per_source:
                per_source[src] = "unreachable"

    results: list[dict[str, Any]] = []
    for c in cases:
        src = c["source"]
        matched = next((v for k, v in per_source.items() if k.endswith(src.rsplit("/", 1)[-1])), None)
        if matched is None:
            results.append({"case": c["id"], "expected": c["expected"],
                            "conclusion": "no_conclusion", "reason": "DepReach 无该文件结论"})
        else:
            results.append({"case": c["id"], "expected": c["expected"],
                            "conclusion": matched, "correct": matched == c["expected"]})
    return _summarize(manifest, results, engine_ready=True)


def _summarize(manifest: dict[str, Any], results: list[dict[str, Any]], engine_ready: bool) -> dict[str, Any]:
    judged = [r for r in results if r["conclusion"] != "no_conclusion"]
    correct = sum(1 for r in judged if r.get("correct"))
    minimum = int((manifest.get("metrics_expectation") or {}).get("minimum_correct", len(judged)))
    return {
        "benchmark": manifest.get("name"),
        "target_cve": manifest.get("target_cve"),
        "engine_ready": engine_ready,
        "cases": results,
        "summary": {
            "total": len(results),
            "judged": len(judged),
            "correct": correct,
            "no_conclusion": len(results) - len(judged),
            "passed": engine_ready and correct >= minimum and len(judged) == len(results),
        },
        "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }


def to_markdown(r: dict[str, Any]) -> str:
    lines = [
        f"# 可达性基准报告（R-01）—— {r.get('target_cve')}",
        "",
        f"- 引擎就绪：{r['engine_ready']}",
        f"- 判定：{r['summary']['correct']}/{r['summary']['judged']} 正确，"
        f"no_conclusion {r['summary']['no_conclusion']}",
        f"- **总体：{'PASS' if r['summary']['passed'] else 'FAIL / 未完成'}**",
        "",
        "| 用例 | 期望 | 结论 | 依据 |",
        "|---|---|---|---|",
    ]
    for c in r["cases"]:
        lines.append(f"| {c['case']} | {c['expected']} | {c['conclusion']} | {str(c.get('reason', ''))[:80]} |")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="DepReach 可达性基准（R-01）")
    ap.add_argument("--dataset", default="datasets/reachability-java")
    ap.add_argument("--depreach-path", default="", help="缺省走已安装模块 autodiscover")
    ap.add_argument("--out", default="reachability-benchmark", help="输出目录")
    args = ap.parse_args()

    dataset = Path(args.dataset)
    report = run_benchmark(dataset, args.depreach_path)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "reachability-benchmark.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    md = to_markdown(report)
    (out_dir / "reachability-benchmark.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"\n[输出] {out_dir}/reachability-benchmark.json / .md")
    return 0 if report["summary"]["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
