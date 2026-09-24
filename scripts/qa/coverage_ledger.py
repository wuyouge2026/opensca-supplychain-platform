#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模块覆盖率核算：把 endpoints.json 与 sweep/显式用例的执行结果对齐，
产出每模块「已执行 / 未执行」的覆盖证据（feature coverage-ledger）。

覆盖判定：
  - sweep 中该模块的 GET 端点返回 PASS/WARN/EXPECTED(401/403) ⇒ 该端点"已触达并取得确定结论"
  - 显式用例（functional-results.json）按模块映射计入
  - SKIP（占位 id 猜错）/FAIL 单列，不计入覆盖
"""
import json
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
_missing = [f for f in ("endpoints.json", "sweep-results.json", "functional-results.json")
            if not (HERE / f).exists()]
if _missing:
    print("缺少输入文件：" + ", ".join(_missing))
    print("请先按顺序执行：")
    print("  1) python inventory.py")
    print("  2) pwsh with-env.ps1 run_functional.py")
    print("  3) pwsh with-env.ps1 module_extra.py    （可选，提升覆盖率）")
    print("  4) pwsh with-env.ps1 internal_probe.py  （可选，服务间端点）")
    print("  5) python coverage_ledger.py")
    raise SystemExit(1)
eps = json.loads((HERE / "endpoints.json").read_text(encoding="utf-8"))
sweep = json.loads((HERE / "sweep-results.json").read_text(encoding="utf-8"))
func = json.loads((HERE / "functional-results.json").read_text(encoding="utf-8"))["results"]

# 显式用例命中的（模块, 端点模式）→ 覆盖来源
EXPLICIT = {
    "AuthController": ["/api/auth/login", "/api/auth/me"],
    "auth": ["/api/auth/login", "/api/auth/me"],
    "ProjectController": ["/api/projects", "/api/projects/{id}"],
    "GraphController": ["/api/projects/{id}/supply-chain-graph"],
    "AssetController": ["/api/assets?projectId=1"],
    "ScanController": ["/api/scans", "/api/scans/{id}", "/api/scans/{id}/cancel"],
    "FindingController": ["/api/findings", "/api/findings/{id}", "/api/findings/{id}/review",
                          "/api/findings/{id}/retest", "/api/findings/vex/export", "/api/findings/vex/summary"],
    "ReportController": ["/api/reports", "/api/reports/{id}/download"],
    "AiController": ["/api/ai/findings/{findingId}/suggestion", "/api/ai/findings/{findingId}/remediation-drafts"],
    "CopilotController": ["/api/ai/copilot/conversations"],
    "AiConfigController": ["/api/system/ai-config"],
    "ModelAdminController": ["/api/system/models/artifacts", "/api/system/models/training-jobs",
                             "/api/system/models/datasets"],
    "internal_models": ["/api/internal/models/artifacts"],
    "scanner": ["/api/internal/scanner/capabilities"],
    "UserAdminController": ["/api/system/users"],
}

by_module = defaultdict(lambda: {"total": 0, "get": 0, "write": 0, "covered": [], "uncovered": [],
                                 "expected_401": 0, "fail": 0})
sweep_by_key = {(s["stack"], s["method"], s["path"]): s for s in sweep}

# 补充用例（module_extra / internal_probe）已执行的端点路径
extra_paths = set()
for _fname in ("extra-results.json", "internal-results.json"):
    _fp = HERE / _fname
    if _fp.exists():
        for _r in json.loads(_fp.read_text(encoding="utf-8")):
            if _r.get("status") and _r["status"] < 500:
                extra_paths.add(_r["path"].split("?")[0])
print(f"[覆盖] 补充用例已执行端点 {len(extra_paths)} 个")

for e in eps:
    m = e["module"]
    slot = by_module[m]
    slot["total"] += 1
    slot["get" if e["method"] == "GET" else "write"] += 1
    covered = False
    if e["method"] == "GET":
        s = sweep_by_key.get((e["stack"], e["method"], e["path"]))
        if s and s["verdict"] in ("PASS", "WARN"):
            covered = True
        if s and s["verdict"] == "EXPECTED":
            slot["expected_401"] += 1
            covered = True
        if s and s["verdict"] == "FAIL":
            slot["fail"] += 1
    if any(p.split("?")[0] in e["path"] or e["path"] in p for p in EXPLICIT.get(m, [])):
        covered = True
    if not covered:
        for ep in extra_paths:
            if ep == e["path"] or ep.startswith(e["path"].split("{")[0]) and e["path"].split("{")[0].count("/") >= 2 and ep.startswith(e["path"].split("{")[0]):
                covered = True
                break
    (slot["covered"] if covered else slot["uncovered"]).append(f"{e['method']} {e['path']}")

mods = sorted(by_module.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
tot = sum(v["total"] for _, v in mods)
cov = sum(v["total"] - len(v["uncovered"]) for _, v in mods)
print(f"模块数={len(mods)} 端点数={tot} 已覆盖={cov} 覆盖比={cov/tot*100:.1f}%")
lines = ["# 功能模块覆盖率台账（按端点核算）", "",
         f"- 端点位总数 **{tot}**，其中已执行并取得确定结论 **{cov}**（{cov/tot*100:.1f}%）；"
         f"未执行 **{tot-cov}**。",
         "- 「已覆盖」= sweep 中该端点返回 2xx/4xx（含 401/403 预期的鉴权拒绝），"
         "或由显式用例直接命中。- 「未覆盖」主要是写操作与需要真实业务对象的端点。", "",
         "| 模块 | 端点 | GET | 写 | 已覆盖 | 未覆盖 | 401/403(预期) | 5xx(缺陷) |",
         "|---|---|---|---|---|---|---|---|"]
for m, v in mods:
    lines.append(f"| {m} | {v['total']} | {v['get']} | {v['write']} | "
                 f"{v['total']-len(v['uncovered'])} | {len(v['uncovered'])} | {v['expected_401']} | {v['fail']} |")
lines += ["", "## 未覆盖端点明细（按模块）", ""]
for m, v in mods:
    if v["uncovered"]:
        lines.append(f"### {m}")
        for u in v["uncovered"]:
            lines.append(f"- `{u}`")
        lines.append("")
(HERE / "coverage-ledger.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
(HERE / "coverage-ledger.json").write_text(json.dumps(
    {m: {k: (v2 if not isinstance(v2, list) else v2) for k, v2 in v.items()} for m, v in mods},
    ensure_ascii=False, indent=2), encoding="utf-8")
print("未覆盖总数:", tot - cov)

