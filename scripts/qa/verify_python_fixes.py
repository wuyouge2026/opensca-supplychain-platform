#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Python 侧修复的运行时验证：D10 路径归一 + D5 进度/RUNNING 上报。"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import SPRING, http, jload, USER, PWD  # noqa: E402

H = {"X-Forwarded-For": "10.91.0.1"}
REPO = Path(__file__).resolve().parents[5] / "opensca"
sys.path.insert(0, str(REPO / "opensca_scanner"))
from opensca_scanner.core.evidence_paths import public_path  # noqa: E402


def sql(q):
    out = subprocess.run(["docker", "exec", "-i", "opensca-mysql", "sh", "-c",
                          f'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -B -e "{q}"'],
                         capture_output=True, text=True, timeout=60)
    return out.stdout.strip()


def main():
    print("=== D10 路径归一（单元级） ===")
    cases = [
        ("/tmp/opensca-scan-w1wjethe/project/nginx.conf", "nginx.conf"),
        ("/tmp/opensca-scan-5y14o5tq/project/Dockerfile", "Dockerfile"),
        ("src/main/App.java", "src/main/App.java"),
        (None, ""),
    ]
    ok = True
    for raw, want in cases:
        got = public_path(raw)
        ok = ok and got == want
        print(f"  public_path({raw!r}) = {got!r}（期望 {want!r}）{'' if got == want else '  ✗'}")
    print(f"[{'PASS' if ok else 'FAIL'}] D10 路径归一")

    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")

    print("\n=== D5 扫描进行中状态落库（真实触发一次复测） ===")
    st, _, body, _ = http("POST", f"{SPRING}/api/findings/1276/retest", tok,
                          {"scanTaskId": 52, "comment": "验证进度上报"}, headers=H)
    print("  触发复测 HTTP", st, body.decode("utf-8", "replace")[:160])
    task_id = sql("SELECT scan_task_id FROM opensca.finding_retest ORDER BY id DESC LIMIT 1")
    print("  复测任务 id =", task_id)

    seen = []
    for i in range(8):
        time.sleep(15)
        row = sql(f"SELECT status, progress FROM opensca.scan_task WHERE id={task_id}")
        seen.append(row)
        print(f"  +{(i+1)*15}s: {row}")
        if row.startswith("COMPLETED") or row.startswith("FAILED"):
            break
    running = any(r.startswith("RUNNING") for r in seen)
    print(f"[{'PASS' if running else 'FAIL'}] D5 观测到 RUNNING 状态（修复前全程 QUEUED）")


if __name__ == "__main__":
    main()
