#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D8 复验：统计接口 + 服务端分页 + /risks 页面渲染（headless 已另行执行）。"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import SPRING, http, jload, USER, PWD  # noqa: E402

H = {"X-Forwarded-For": "10.96.0.1"}


def sql(q):
    out = subprocess.run(["docker", "exec", "-i", "opensca-mysql", "sh", "-c",
                          f'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -B -e "{q}"'],
                         capture_output=True, text=True, timeout=60)
    return out.stdout.strip()


def main():
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")

    st, _, body, _ = http("GET", f"{SPRING}/api/findings/stats", tok, headers=H, timeout=60)
    stats = jload(body) or {}
    db_total = sql("SELECT COUNT(*) FROM opensca.finding f LEFT JOIN opensca.project p ON p.id=f.project_id "
                   "WHERE p.tenant_id = 1 OR (f.project_id IS NULL AND f.scan_task_id IN "
                   "(SELECT id FROM opensca.scan_task WHERE tenant_id = 1))")
    ok_stats = st == 200 and int(stats.get("total", -1)) == int(db_total or 0)
    print(f"[{'PASS' if ok_stats else 'FAIL'}] GET /api/findings/stats HTTP {st} -> total={stats.get('total')} "
          f"（DB 同口径={db_total}）bySeverity={json.dumps(stats.get('bySeverity'), ensure_ascii=False)}")

    st, hdr, body, _ = http("GET", f"{SPRING}/api/findings?page=0&size=5", tok, headers=H, timeout=60)
    arr = jload(body)
    arr = arr if isinstance(arr, list) else []
    total_hdr = hdr.get("X-Total-Count")
    # X-Total-Count 是字符串、stats.total 是数字：统一转 int 再比
    # （此前直接 == 比较类型不同，会误报 FAIL，实际数据一致）
    def _as_int(value):
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return None

    ok_page = (st == 200 and len(arr) == 5 and _as_int(total_hdr) is not None
               and _as_int(total_hdr) == _as_int(stats.get("total")))
    print(f"[{'PASS' if ok_page else 'FAIL'}] GET /api/findings?page=0&size=5 HTTP {st} -> {len(arr)} 条, "
          f"X-Total-Count={total_hdr}（应与 stats.total={stats.get('total')} 一致）")

    st, hdr, body, _ = http("GET", f"{SPRING}/api/findings?page=1&size=5", tok, headers=H, timeout=60)
    arr2 = jload(body)
    arr2 = arr2 if isinstance(arr2, list) else []
    ok_second = st == 200 and len(arr2) == 5 and (not arr or arr2[0]["id"] != arr[0]["id"])
    print(f"[{'PASS' if ok_second else 'FAIL'}] 第 2 页与第 1 页不重复 -> id 首项 {arr[0]['id'] if arr else '-'} vs "
          f"{arr2[0]['id'] if arr2 else '-'}")

    ok = ok_stats and ok_page and ok_second
    print(f"\n[d8] {'全部通过' if ok else '存在失败项'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
