#!/usr/bin/env python3
"""切流灰度对比：Python 扫描器 vs Go 扫描器（report.json / summary）。

用途：Phase 3 切流前对同一输入双跑两套扫描器，逐项对比交付物差异，作为灰度验收与豁免记录依据。

用法：
    python scripts/ops/compare_go_python_reports.py \
        --python-report py/report.json --go-report go/report.json \
        [--python-summary py/summary.json --go-summary go/summary.json] \
        [--strict-text] [--json]

对比口径：
  - summary：total_components / vulnerable_components / total_findings / overall_score(±0.01) /
    overall_level / dimension_scores(各维 ±0.01)
  - findings：去重键 + 位置（rule_id|component_name|component_version|category|severity|status|
    file_path|start_line|line|end_line|url|endpoint）；默认不比较 description/recommendation 文案，
    --strict-text 时一并比较
  - components：(name, version) 集合、risk_score(±0.01)、risk_level、license_spdx_id
  - engine_coverage（可选 summary JSON）：stage → (ran, findings)

退出码：0 一致；1 存在差异；2 参数/文件/格式错误。
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SCORE_TOLERANCE = 0.01

SUMMARY_EXACT_KEYS = ("total_components", "vulnerable_components", "total_findings", "overall_level")
SUMMARY_SCORE_KEYS = ("overall_score",)
DIMENSION_KEYS = (
    "vulnerability_density",
    "exploit_difficulty",
    "malicious_risk",
    "license_risk",
    "source_risk",
    "version_policy",
    "deprecated",
)


def _load_json(path: str, label: str) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"{label} 文件不存在: {path}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{label} 无法解析为 JSON: {path} ({exc})") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} 顶层必须是 JSON 对象: {path}")
    return data


def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _close(a: Any, b: Any, tol: float = SCORE_TOLERANCE) -> bool:
    return abs(_num(a) - _num(b)) <= tol


def _finding_key(f: dict[str, Any], strict_text: bool) -> tuple:
    extra = f.get("extra_data") if isinstance(f.get("extra_data"), dict) else {}
    key = (
        f.get("rule_id", ""),
        f.get("component_name", ""),
        f.get("component_version", ""),
        f.get("category", ""),
        f.get("severity", ""),
        f.get("status", "open"),
        extra.get("file_path", ""),
        str(extra.get("start_line", "")),
        str(extra.get("line", "")),
        str(extra.get("end_line", "")),
        extra.get("url", ""),
        extra.get("endpoint", ""),
    )
    if strict_text:
        key = key + (f.get("description", ""), f.get("recommendation", ""))
    return key


def _fmt_key(key: tuple) -> str:
    return "|".join(str(part) for part in key)


def compare_reports(
    py_report: dict[str, Any], go_report: dict[str, Any], *, strict_text: bool = False
) -> dict[str, Any]:
    """对比两份 report.json，返回结构化差异。"""
    diffs: dict[str, Any] = {
        "summary": [],
        "dimension_scores": [],
        "findings": {"missing_in_go": [], "extra_in_go": [], "count_diff": []},
        "severity_distribution": [],
        "components": {"missing_in_go": [], "extra_in_go": [], "field_diff": []},
    }

    # ── summary ──
    py_sum = py_report.get("summary") if isinstance(py_report.get("summary"), dict) else {}
    go_sum = go_report.get("summary") if isinstance(go_report.get("summary"), dict) else {}
    for key in SUMMARY_EXACT_KEYS:
        if py_sum.get(key) != go_sum.get(key):
            diffs["summary"].append(f"{key}: python={py_sum.get(key)!r} go={go_sum.get(key)!r}")
    for key in SUMMARY_SCORE_KEYS:
        if not _close(py_sum.get(key), go_sum.get(key)):
            diffs["summary"].append(f"{key}: python={py_sum.get(key)!r} go={go_sum.get(key)!r}")

    # ── dimension_scores ──
    py_dim = py_report.get("dimension_scores") if isinstance(py_report.get("dimension_scores"), dict) else {}
    go_dim = go_report.get("dimension_scores") if isinstance(go_report.get("dimension_scores"), dict) else {}
    for key in DIMENSION_KEYS:
        if not _close(py_dim.get(key), go_dim.get(key)):
            diffs["dimension_scores"].append(f"{key}: python={py_dim.get(key)!r} go={go_dim.get(key)!r}")

    # ── findings ──
    py_findings = py_report.get("findings") if isinstance(py_report.get("findings"), list) else []
    go_findings = go_report.get("findings") if isinstance(go_report.get("findings"), list) else []
    py_counter = Counter(_finding_key(f, strict_text) for f in py_findings if isinstance(f, dict))
    go_counter = Counter(_finding_key(f, strict_text) for f in go_findings if isinstance(f, dict))
    for key, count in (py_counter - go_counter).items():
        for _ in range(count):
            diffs["findings"]["missing_in_go"].append(_fmt_key(key))
    for key, count in (go_counter - py_counter).items():
        for _ in range(count):
            diffs["findings"]["extra_in_go"].append(_fmt_key(key))

    py_sev = Counter(str(f.get("severity", "")) for f in py_findings if isinstance(f, dict))
    go_sev = Counter(str(f.get("severity", "")) for f in go_findings if isinstance(f, dict))
    for sev in sorted(set(py_sev) | set(go_sev)):
        if py_sev.get(sev, 0) != go_sev.get(sev, 0):
            diffs["severity_distribution"].append(
                f"{sev}: python={py_sev.get(sev, 0)} go={go_sev.get(sev, 0)}"
            )

    # ── components ──
    def _comp_map(report: dict[str, Any]) -> dict[tuple, dict[str, Any]]:
        out: dict[tuple, dict[str, Any]] = {}
        for c in report.get("components") if isinstance(report.get("components"), list) else []:
            if isinstance(c, dict):
                out[(str(c.get("name", "")), str(c.get("version", "")))] = c
        return out

    py_comps = _comp_map(py_report)
    go_comps = _comp_map(go_report)
    for key in sorted(set(py_comps) - set(go_comps)):
        diffs["components"]["missing_in_go"].append(f"{key[0]}@{key[1]}")
    for key in sorted(set(go_comps) - set(py_comps)):
        diffs["components"]["extra_in_go"].append(f"{key[0]}@{key[1]}")
    for key in sorted(set(py_comps) & set(go_comps)):
        py_c, go_c = py_comps[key], go_comps[key]
        label = f"{key[0]}@{key[1]}"
        if not _close(py_c.get("risk_score"), go_c.get("risk_score")):
            diffs["components"]["field_diff"].append(
                f"{label} risk_score: python={py_c.get('risk_score')!r} go={go_c.get('risk_score')!r}"
            )
        for field in ("risk_level", "license_spdx_id"):
            if py_c.get(field) != go_c.get(field):
                diffs["components"]["field_diff"].append(
                    f"{label} {field}: python={py_c.get(field)!r} go={go_c.get(field)!r}"
                )

    identical = (
        not diffs["summary"]
        and not diffs["dimension_scores"]
        and not diffs["findings"]["missing_in_go"]
        and not diffs["findings"]["extra_in_go"]
        and not diffs["severity_distribution"]
        and not diffs["components"]["missing_in_go"]
        and not diffs["components"]["extra_in_go"]
        and not diffs["components"]["field_diff"]
    )
    return {
        "identical": identical,
        "counts": {
            "python_findings": len(py_findings),
            "go_findings": len(go_findings),
            "python_components": len(py_comps),
            "go_components": len(go_comps),
        },
        "diffs": diffs,
    }


def compare_coverage(py_summary: dict[str, Any], go_summary: dict[str, Any]) -> list[str]:
    """对比回调 summary 里的 engine_coverage：stage → (ran, findings)。"""
    def _map(summary: dict[str, Any]) -> dict[str, tuple]:
        out: dict[str, tuple] = {}
        for item in summary.get("engine_coverage") or []:
            if isinstance(item, dict):
                out[str(item.get("stage", ""))] = (bool(item.get("ran")), int(item.get("findings") or 0))
        return out

    py_cov, go_cov = _map(py_summary), _map(go_summary)
    diffs: list[str] = []
    for stage in sorted(set(py_cov) | set(go_cov)):
        if stage not in go_cov:
            diffs.append(f"{stage}: python={py_cov[stage]} go=<missing>")
        elif stage not in py_cov:
            diffs.append(f"{stage}: python=<missing> go={go_cov[stage]}")
        elif py_cov[stage] != go_cov[stage]:
            diffs.append(f"{stage}: python={py_cov[stage]} go={go_cov[stage]}")
    return diffs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="对比 Python 与 Go 扫描器报告（灰度验收）")
    parser.add_argument("--python-report", required=True, help="Python 扫描器 report.json")
    parser.add_argument("--go-report", required=True, help="Go 扫描器 report.json")
    parser.add_argument("--python-summary", default="", help="可选：Python 回调 summary JSON（含 engine_coverage）")
    parser.add_argument("--go-summary", default="", help="可选：Go 回调 summary JSON（含 engine_coverage）")
    parser.add_argument("--strict-text", action="store_true", help="同时比较 description/recommendation 文案")
    parser.add_argument("--json", action="store_true", help="输出机器可读 JSON")
    args = parser.parse_args(argv)

    try:
        py_report = _load_json(args.python_report, "python-report")
        go_report = _load_json(args.go_report, "go-report")
    except (FileNotFoundError, ValueError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2

    result = compare_reports(py_report, go_report, strict_text=args.strict_text)
    coverage_diffs: list[str] = []
    if args.python_summary and args.go_summary:
        try:
            py_summary = _load_json(args.python_summary, "python-summary")
            go_summary = _load_json(args.go_summary, "go-summary")
        except (FileNotFoundError, ValueError) as exc:
            print(f"错误: {exc}", file=sys.stderr)
            return 2
        coverage_diffs = compare_coverage(py_summary, go_summary)

    identical = bool(result["identical"]) and not coverage_diffs
    output = dict(result)
    output["engine_coverage_diff"] = coverage_diffs
    output["identical"] = identical

    if args.json:
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0 if identical else 1

    counts = result["counts"]
    print(
        f"Python: {counts['python_components']} 组件 / {counts['python_findings']} 发现；"
        f"Go: {counts['go_components']} 组件 / {counts['go_findings']} 发现"
    )
    if identical:
        print("一致：summary / 维度分 / findings / severity 分布 / 组件 / engine_coverage 均无差异")
        return 0
    diffs = result["diffs"]
    if diffs["summary"]:
        print("summary 差异:")
        for line in diffs["summary"]:
            print(f"  - {line}")
    if diffs["dimension_scores"]:
        print("dimension_scores 差异:")
        for line in diffs["dimension_scores"]:
            print(f"  - {line}")
    for key, label in (
        ("missing_in_go", "Go 缺少的发现"),
        ("extra_in_go", "Go 多出的发现"),
    ):
        for line in diffs["findings"][key]:
            print(f"{label}: {line}")
    if diffs["severity_distribution"]:
        print("severity 分布差异:")
        for line in diffs["severity_distribution"]:
            print(f"  - {line}")
    if diffs["components"]["missing_in_go"]:
        print(f"Go 缺少的组件: {diffs['components']['missing_in_go']}")
    if diffs["components"]["extra_in_go"]:
        print(f"Go 多出的组件: {diffs['components']['extra_in_go']}")
    for line in diffs["components"]["field_diff"]:
        print(f"组件字段差异: {line}")
    if coverage_diffs:
        print("engine_coverage 差异:")
        for line in coverage_diffs:
            print(f"  - {line}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
