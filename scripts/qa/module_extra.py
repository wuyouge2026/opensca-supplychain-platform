#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""补充模块用例：对需要真实业务对象/参数的模块逐个触达并取结论。

覆盖模块：供应商、检查表（模板/事实/评估详情）、SBOM（列表/详情/组件/许可证/漏洞/统计/下载/对比）、
证据、合规、审计、系统设置、许可证策略、情报预警、私有仓库、Webhook、企业驾驶舱、运行时依赖、
二进制/固件、漏洞影响分析。
只做读操作与幂等查询；结果落 extra-results.json。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import SPRING, FASTAPI, http, jload, USER, PWD  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS: list[dict] = []


def rec(module, path, status, note="", ms=0):
    RESULTS.append({"module": module, "path": path, "status": status, "note": note, "ms": round(ms)})
    flag = "OK " if status and status < 400 else ("AUTH" if status in (401, 403, 404) else "!! ")
    print(f"[{flag}] {module:<22} {path:<58} -> {status} {note[:80]}", flush=True)


def probe(token, module, path, timeout=60, headers=None, base=None):
    st, _, body, ms = http("GET", (base or SPRING) + path, token, timeout=timeout, headers=headers)
    note = body.decode("utf-8", "replace")[:100] if st >= 400 else f"{len(body)}B"
    rec(module, path, st, note, ms)
    return st, body


def main():
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")
    if not tok:
        print("登录失败")
        return 1
    H = {"X-Forwarded-For": "10.70.0.1"}  # 独占限流桶，避免与其它测试互相干扰

    # 供应商
    st, body = probe(tok, "供应商", "/api/suppliers", headers=H)
    sups = jload(body) or []
    if isinstance(sups, list) and sups:
        probe(tok, "供应商", f"/api/suppliers/{sups[0]['id']}", headers=H)

    # 检查表
    probe(tok, "检查表", "/api/checklist/templates", headers=H)
    probe(tok, "检查表", "/api/checklist/facts?projectId=50", headers=H)
    st, body = probe(tok, "检查表", "/api/checklist/assessments?projectId=50", headers=H)
    ass = jload(body) or []
    if isinstance(ass, list) and ass:
        aid = ass[0].get("id")
        for sub in (f"/api/checklist/assessments/{aid}", f"/api/checklist/assessments/{aid}/manual-facts",
                    f"/api/checklist/assessments/{aid}/report-blocks"):
            probe(tok, "检查表", sub, headers=H)

    # SBOM
    st, body = probe(tok, "SBOM", "/api/sbom?projectId=50", headers=H)
    sboms = jload(body) or []
    if isinstance(sboms, list) and sboms:
        sid = sboms[0].get("id")
        for sub in (f"/api/sbom/{sid}", f"/api/sbom/{sid}/components", f"/api/sbom/{sid}/licenses",
                    f"/api/sbom/{sid}/vulnerabilities", f"/api/sbom/{sid}/statistics"):
            probe(tok, "SBOM", sub, headers=H)
        st2, _, _, _ = http("GET", f"{SPRING}/api/sbom/{sid}/download", tok, headers=H, timeout=120)
        rec("SBOM", f"/api/sbom/{sid}/download", st2, "下载")
    if isinstance(sboms, list) and len(sboms) >= 2:
        probe(tok, "SBOM", f"/api/sbom/compare?base={sboms[0].get('name', 'a')}&target={sboms[1].get('name', 'b')}", headers=H)

    # 证据 / 合规 / 审计 / 设置
    probe(tok, "证据", "/api/evidence", headers=H)
    probe(tok, "证据", "/api/projects/50/evidence/export", headers=H, timeout=120)
    probe(tok, "合规", "/api/compliance/controls", headers=H)
    probe(tok, "合规", "/api/compliance/check/52", headers=H)
    probe(tok, "审计", "/api/audit?limit=5", headers=H)
    probe(tok, "系统设置", "/api/system/settings", headers=H)
    probe(tok, "系统设置", "/api/system/libpack", headers=H)

    # 许可证策略（LicensePolicyController 真实路径）
    probe(tok, "许可证策略", "/api/license-policy", headers=H)
    probe(tok, "许可证策略", "/api/license-policy/evaluate", headers=H)
    probe(tok, "许可证策略", "/api/license-policy/spdx-ids", headers=H)
    probe(tok, "许可证策略", "/api/projects/50/license-policy/evaluate", headers=H)
    probe(tok, "许可证策略", "/api/projects/50/license-policy/appendix", headers=H)

    # 情报 / 私有仓库 / Webhook / 运行时（均在扫描器服务 :8000 上）
    probe(tok, "情报预警", "/api/intel/state", headers=H, base=FASTAPI)
    probe(tok, "私有仓库扫描", "/api/registries/configs", headers=H, base=FASTAPI)
    probe(tok, "Webhook 自动扫描", "/api/webhooks/configs", headers=H, base=FASTAPI)
    probe(tok, "运行时依赖", "/api/runtime-deps", headers=H, base=FASTAPI)
    probe(tok, "企业驾驶舱", "/api/enterprise/dashboard", headers=H)
    probe(tok, "企业驾驶舱", "/api/enterprise/dashboard/export", headers=H, base=FASTAPI)

    # 二进制 / 固件 / 漏洞影响
    probe(tok, "二进制制品", "/api/binary/info/1", headers=H)
    probe(tok, "固件分析", "/api/projects/50/firmware/status/1", headers=H)
    probe(tok, "漏洞影响分析", "/api/vulnerabilities/CVE-2021-44228/impact", headers=H)

    # AI 修复草稿（列表）
    probe(tok, "修复草稿", "/api/ai/remediation-drafts", headers=H)
    probe(tok, "AI", "/api/ai/findings/batch-suggest", headers=H)

    (HERE / "extra-results.json").write_text(json.dumps(RESULTS, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = sum(1 for r in RESULTS if r["status"] and r["status"] < 400)
    print(f"\n[extra] 用例 {len(RESULTS)} 条，2xx {ok} 条，401/403/404 {sum(1 for r in RESULTS if r['status'] in (401,403,404))} 条，"
          f"5xx {sum(1 for r in RESULTS if r['status'] and r['status'] >= 500)} 条")
    return 0


if __name__ == "__main__":
    sys.exit(main())
