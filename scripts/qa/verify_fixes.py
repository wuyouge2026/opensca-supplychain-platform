#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""修复后的针对性验证（对应缺陷 D1/D2/D5/D6/D7/D4）。

每个用例打印 PASS/FAIL 与关键证据，便于直接粘贴到缺陷清单。
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import SPRING, http, jload, USER, PWD  # noqa: E402

H = {"X-Forwarded-For": "10.90.0.1"}
RESULTS = []


def rec(tid, name, ok, detail):
    RESULTS.append({"id": tid, "name": name, "pass": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {tid:<10} {name} :: {detail}", flush=True)


def sql(query):
    out = subprocess.run(["docker", "exec", "-i", "opensca-mysql", "sh", "-c",
                          f'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -B -e "{query}"'],
                         capture_output=True, text=True, timeout=60)
    return out.stdout.strip()


def main():
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")
    rec("V-AUTH", "登录取令牌", bool(tok), f"HTTP {st}")

    # D2：伪造 X-Forwarded-For 不得换桶绕过
    probe = f"{SPRING}/api/findings?page=1&size=1"
    codes = []
    for i in range(1, 5):
        st, _, _, _ = http("GET", probe, None, headers={"X-Forwarded-For": f"10.99.{i}.{i}"}, timeout=30)
        codes.append(st)
    # 关键判据：不同伪造 XFF 必须落到同一个桶——耗尽后应一起被限流
    st_before = None
    for _ in range(140):
        st_before, _, _, _ = http("GET", probe, None, timeout=30)
        if st_before == 429:
            break
    after = []
    for i in range(5, 9):
        st, _, _, _ = http("GET", probe, None, headers={"X-Forwarded-For": f"10.99.{i}.{i}"}, timeout=30)
        after.append(st)
    bypassed = all(c != 429 for c in after)
    rec("V-D2", "伪造 XFF 换桶绕过已修复", not bypassed,
        f"本机桶 429={st_before == 429}；换伪造 XFF 后 {after}（仍应 429）")

    # 修复后分桶键不再受 XFF 影响，刚才的突刺会打满本客户端配额；等一个窗口再继续
    time.sleep(62)

    # D7：孤儿 finding（project_id 为空）应可见
    st, _, body, _ = http("GET", f"{SPRING}/api/findings", tok, headers={"X-Forwarded-For": "10.90.0.2"}, timeout=120)
    arr = jload(body) or []
    if not isinstance(arr, list):
        rec("V-D7", "未归属发现可见", False, f"列表返回非数组（HTTP {st}）：{str(arr)[:120]}")
        arr = []
    db_total = sql("SELECT COUNT(*) FROM opensca.finding")
    orphans = sql("SELECT COUNT(*) FROM opensca.finding WHERE project_id IS NULL")
    visible_orphans = [f.get("id") for f in arr if f.get("projectId") in (None, 0)]
    rec("V-D7", "未归属发现可见", len(visible_orphans) > 0 or orphans == "0",
        f"接口返回 {len(arr)} 条 / DB {db_total} 条；孤儿 {orphans} 条，其中可见 {len(visible_orphans)} 条 {visible_orphans[:5]}")

    # D8：服务端分页生效（X-Total-Count + 条数受 size 限制）
    st, hdr, body, _ = http("GET", f"{SPRING}/api/findings?page=0&size=5", tok,
                            headers={"X-Forwarded-For": "10.90.0.3"}, timeout=60)
    arr = jload(body) or []
    total_hdr = hdr.get("X-Total-Count")
    rec("V-D8", "服务端分页（size=5）", st == 200 and len(arr) <= 5 and total_hdr is not None,
        f"HTTP {st}，返回 {len(arr)} 条（≤5），X-Total-Count={total_hdr}")

    # D6：终态一致性（迁移后不应再有 COMPLETED 且 progress≠100）
    bad = sql("SELECT COUNT(*) FROM opensca.scan_task WHERE status='COMPLETED' AND progress<>100")
    rec("V-D6", "COMPLETED 与 progress=100 一致", bad == "0", f"不一致任务数={bad}")

    # D1：回收器已清理历史陈旧任务，且不存在长期非终态任务
    stale = sql("SELECT COUNT(*) FROM opensca.scan_task WHERE status IN ('CREATED','QUEUED','RUNNING') "
                "AND updated_at < NOW() - INTERVAL 30 MINUTE")
    rec("V-D1", "无非终态陈旧任务（>30min）", stale == "0", f"陈旧任务数={stale}")

    # D4：平台 AI 配置已指向微调产物且已启用
    st, _, body, _ = http("GET", f"{SPRING}/api/system/ai-config", tok, headers={"X-Forwarded-For": "10.90.0.4"})
    cfg = jload(body) or {}
    rec("V-D4", "AI 配置生效（启用 + 指向微调产物）",
        bool(cfg.get("ai_enabled")) and "ft_" in str(cfg.get("ai_model_path")),
        json.dumps({k: cfg.get(k) for k in ("ai_enabled", "ai_model_path", "ai_threshold")}, ensure_ascii=False))

    ok = sum(1 for r in RESULTS if r["pass"])
    print(f"\n[verify] {ok}/{len(RESULTS)} 通过")
    Path(Path(__file__).resolve().parent / "verify-fixes.json").write_text(
        json.dumps(RESULTS, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if ok == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
