#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""服务间内网端点功能验证：用 X-Internal-Token + 操作者声明访问扫描器服务。

说明：这些模块只暴露在扫描器服务（:8000），Java 后端以服务间凭据调用；浏览器不直连。
凭据从环境变量读取（由 with-env.ps1 注入），脚本不打印任何密文。
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import FASTAPI, http, jload  # noqa: E402

HERE = Path(__file__).resolve().parent
TOKEN = os.environ.get("OPENSCA_INTERNAL_TOKEN", "").strip()
H = {"X-Internal-Token": TOKEN, "X-OpenSCA-Actor": "admin", "X-OpenSCA-Actor-Role": "ADMINED"}

RESULTS: list[dict] = []


def probe(method, path, body=None, expect=(200, 404)):
    st, _, payload, ms = http(method, FASTAPI + path, None, body=body, headers=H, timeout=120)
    txt = payload.decode("utf-8", "replace")
    ok = st in expect
    RESULTS.append({"method": method, "path": path, "status": st, "ms": round(ms),
                    "verdict": "PASS" if ok else ("WARN" if st < 500 else "FAIL"),
                    "note": txt[:160]})
    print(f"[{'PASS' if ok else ('WARN' if st < 500 else 'FAIL')}] {method:<5} {path:<52} -> {st} {txt[:90]}", flush=True)
    return st, payload


def main():
    if not TOKEN:
        print("[SKIP] 未取到内部凭据，跳过服务间端点验证")
        return 0
    print(f"[info] 内部凭据已加载（长度 {len(TOKEN)}，不打印）")

    # 平台能力与引擎状态
    probe("GET", "/api/internal/scanner/capabilities")
    probe("GET", "/api/internal/graph/supply-chain", body={"project_id": 50})
    probe("POST", "/api/internal/graph/supply-chain", body={"project_id": 50})
    # 模型/数据集/训练
    probe("GET", "/api/internal/models/artifacts")
    probe("GET", "/api/internal/models/datasets")
    probe("GET", "/api/internal/models/training-jobs")
    # 检查表口径
    probe("GET", "/api/internal/checklist/templates")
    probe("POST", "/api/internal/checklist/autofill", body={"project_id": 50})
    # AI 能力
    probe("GET", "/api/internal/ai/health")
    probe("POST", "/api/ai/fix-suggestion", body={"component": "log4j-core", "version": "2.14.1",
                                                  "title": "Log4Shell", "severity": "critical"})
    probe("POST", "/api/ai/findings/batch-suggest", body={"finding_ids": [1275]})
    # 二进制 / 固件 / 影响分析 / 加密合规
    probe("GET", "/api/binary/info/1")
    probe("GET", "/api/projects/50/firmware/status/1")
    probe("GET", "/api/vulnerabilities/CVE-2021-44228/impact")
    probe("GET", "/api/crypto/rules")
    probe("GET", "/api/assets/1")
    # 私有仓库 / Webhook / 情报 / 企业导出 / 运行时
    probe("GET", "/api/registries/configs")
    probe("GET", "/api/webhooks/configs")
    probe("GET", "/api/intel/state")
    probe("GET", "/api/enterprise/dashboard")
    probe("GET", "/api/enterprise/dashboard/export")
    probe("POST", "/api/runtime-deps", body={"project_id": 50})
    probe("GET", "/api/license/spdx-ids")

    (HERE / "internal-results.json").write_text(json.dumps(RESULTS, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = sum(1 for r in RESULTS if r["verdict"] == "PASS")
    print(f"\n[internal] {len(RESULTS)} 条，PASS={ok} WARN={sum(1 for r in RESULTS if r['verdict']=='WARN')} "
          f"FAIL={sum(1 for r in RESULTS if r['verdict']=='FAIL')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
