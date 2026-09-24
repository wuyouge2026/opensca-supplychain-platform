#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""性能测试（考虑平台限流 RateLimitFilter：100 req/min/IP，/api/scans 10 req/min/IP）。

阶段：
  A 限流边界与分桶键验证（阈值、XFF 是否可换桶）
  B 延迟分位（paced 单客户端，严格落在 100/min 预算内）
  C 多客户端并发（8 个 X-Forwarded-For 客户端 = 8 个独立配额，模拟多用户）
  D 报告下载吞吐（1.1MB × 多客户端）
  E 容器资源采样（过程中）
只做只读请求；产物 perf-results.json / perf-summary.md。
"""
from __future__ import annotations

import json
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_functional import FASTAPI, SPRING, WEB, http, jload, USER, PWD  # noqa: E402

HERE = Path(__file__).resolve().parent
PROBE_URL = f"{SPRING}/api/findings?page=1&size=1"
SCAN_URL = f"{SPRING}/api/scans"

TARGETS = [
    ("健康检查", f"{SPRING}/api/health"),
    ("项目列表", f"{SPRING}/api/projects"),
    ("扫描任务列表", f"{SPRING}/api/scans"),
    ("报告列表", f"{SPRING}/api/reports"),
    ("漏洞清单(全量)", f"{SPRING}/api/findings"),
    ("模型产物列表", f"{SPRING}/api/system/models/artifacts"),
    ("资产清单", f"{SPRING}/api/assets?projectId=1"),
    ("供应链拓扑", f"{SPRING}/api/projects/50/supply-chain-graph"),
    ("扫描器健康", f"{FASTAPI}/api/health"),
    ("前端静态首页", f"{WEB}/"),
]


def pct(vals, p):
    if not vals:
        return None
    v = sorted(vals)
    k = (len(v) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return round(v[lo] + (v[hi] - v[lo]) * (k - lo), 2)


def summarize(lat, codes):
    s = sorted(lat)
    return {
        "n": len(s), "min": round(s[0], 2) if s else None,
        "p50": pct(s, 0.50), "p90": pct(s, 0.90), "p95": pct(s, 0.95),
        "p99": pct(s, 0.99), "max": round(s[-1], 2) if s else None,
        "mean": round(sum(s) / len(s), 2) if s else None,
        "codes": {str(c): codes.count(c) for c in sorted(set(codes))},
        "throttled_429": codes.count(429),
        "failed_5xx": sum(1 for c in codes if c >= 500 or c == 0),
    }


def docker_stats():
    try:
        out = subprocess.run(["docker", "stats", "--no-stream",
                              "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}"],
                             capture_output=True, text=True, timeout=60)
        return [dict(zip(("name", "cpu", "mem", "mem_perc"), l.split("|")))
                for l in out.stdout.strip().splitlines() if l.count("|") == 3]
    except Exception as exc:  # noqa: BLE001
        return [{"error": str(exc)}]


def phase_a_limits():
    """阈值与分桶键：固定桶打到 429；再用伪造 XFF 换桶。"""
    res = {}

    def probe(headers=None, url=PROBE_URL, n=110):
        first429, codes = None, []
        for i in range(1, n + 1):
            st, _, _, _ = http("GET", url, headers=headers, timeout=30)
            codes.append(st)
            if st == 429 and first429 is None:
                first429 = i
        return first429, codes.count(429)

    # 等一个新窗口，避免沿用上一轮残留计数
    time.sleep(62)
    h = {"X-Forwarded-For": "10.30.30.1"}
    first, c429 = probe(headers=h)
    res["threshold_default_path"] = {"bucket_ip": "10.30.30.1", "first_429_at_request": first,
                                     "requests": 110, "http_429_count": c429}
    print(f"[A] 固定 XFF 桶: 首次 429 出现在第 {first} 次请求（阈值应为 100/60s），429 共 {c429} 次")

    # 该桶已被打满：立刻换一个伪造 XFF，若不再 429 → 分桶键可伪造
    bypass = []
    for i in range(2, 7):
        st, _, _, _ = http("GET", PROBE_URL, headers={"X-Forwarded-For": f"10.30.30.{i}"}, timeout=30)
        bypass.append(st)
    res["xff_bucket_key_spoofable"] = {"codes_after_exhausting_first_bucket": bypass,
                                       "bypassed": all(c != 429 for c in bypass)}
    print(f"[A] 耗尽首桶后换伪造 XFF → {bypass}（全非 429 即证明可换桶绕过）")

    # /api/scans 独立且更严格的桶
    time.sleep(62)
    first_scan, c_scan = probe(headers={"X-Forwarded-For": "10.31.31.1"}, url=SCAN_URL, n=14)
    res["threshold_scan_path"] = {"first_429_at_request": first_scan, "requests": 14,
                                  "http_429_count": c_scan}
    print(f"[A] /api/scans 桶: 首次 429 出现在第 {first_scan} 次（阈值应为 10/60s）")
    return res


def phase_b_latency():
    """paced：全局 0.62s 间隔 ≈ 96 req/min，落在单客户端 100/min 预算内。"""
    rows = []
    client = {"X-Forwarded-For": "10.40.0.1"}
    total = 0
    for name, url in TARGETS:
        lat, codes = [], []
        for _ in range(8):
            st, _, _, ms = http("GET", url, None, headers=client, timeout=60)
            lat.append(ms)
            codes.append(st)
            total += 1
            time.sleep(0.62)
        r = summarize(lat, codes)
        r["name"] = name
        r["url"] = url
        rows.append(r)
        print(f"[B] {name:<14} n={r['n']} p50={r['p50']} p95={r['p95']} p99={r['p99']} "
              f"429={r['throttled_429']} 5xx={r['failed_5xx']}", flush=True)
    print(f"[B] 共发出 {total} 个 paced 请求（单客户端预算 100/min）")
    return rows


def phase_c_concurrency(levels=(1, 4, 8, 16), per_client=12):
    """多客户端并发：每个 XFF 客户端一个独立配额，各自顺序发请求。"""
    rows = []
    mix = [u for _, u in TARGETS[:6]]

    def client_worker(cid, n):
        h = {"X-Forwarded-For": f"10.50.{cid}.1"}
        lat, codes = [], []
        for i in range(n):
            st, _, _, ms = http("GET", mix[i % len(mix)], None, headers=h, timeout=90)
            lat.append(ms)
            codes.append(st)
        return lat, codes

    for c in levels:
        lat, codes = [], []
        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=c) as ex:
            futs = [ex.submit(client_worker, cid, per_client) for cid in range(c)]
            for f in futs:
                la, co = f.result()
                lat += la
                codes += co
        dur = time.perf_counter() - t0
        r = summarize(lat, codes)
        r.update({"clients": c, "requests": c * per_client, "seconds": round(dur, 2),
                  "rps": round(c * per_client / dur, 1)})
        rows.append(r)
        print(f"[C] 客户端={c:<3} 请求={c*per_client:<4} {dur:.2f}s rps={r['rps']:<7} "
              f"p50={r['p50']} p95={r['p95']} 429={r['throttled_429']} 5xx={r['failed_5xx']}", flush=True)
        time.sleep(61)  # 让各客户端配额窗口重置，避免跨级污染
    return rows


def phase_d_download():
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token")
    st, _, body, _ = http("GET", f"{SPRING}/api/reports", tok, headers={"X-Forwarded-For": "10.60.0.1"})
    reps = jload(body)
    rid = reps[-1]["id"] if isinstance(reps, list) and reps else 1
    url = f"{SPRING}/api/reports/{rid}/download"
    lat, codes, sizes = [], [], []
    for _ in range(5):
        st, _, body, ms = http("GET", url, tok, headers={"X-Forwarded-For": "10.60.0.1"}, timeout=180)
        lat.append(ms)
        codes.append(st)
        sizes.append(len(body))
        time.sleep(0.7)

    def one(cid):
        h = {"X-Forwarded-For": f"10.61.{cid}.1"}
        st, _, body, ms = http("GET", url, tok, headers=h, timeout=180)
        return st, ms, len(body)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(one, range(1, 9)))
    dur = time.perf_counter() - t0
    out = {
        "report_id": rid, "size_bytes": sizes[-1] if sizes else 0,
        "sequential": summarize(lat, codes),
        "concurrent_8": {"requests": 8, "seconds": round(dur, 2),
                         "rps": round(8 / dur, 2),
                         "mb_per_s": round(8 * (sizes[-1] / 1048576) / dur, 2) if sizes else None,
                         "p95": pct([r[1] for r in res], 0.95), "codes": [r[0] for r in res]},
    }
    print(f"[D] 报告 {sizes[-1] if sizes else 0} bytes：顺序 p50={out['sequential']['p50']}ms；"
          f"并发 8 → {dur:.2f}s, {out['concurrent_8']['mb_per_s']} MB/s")
    return out


def main():
    print("[perf] 资源基线"); baseline = docker_stats()
    limits = phase_a_limits()
    latency = phase_b_latency()
    mid = docker_stats()
    ramp = phase_c_concurrency()
    download = phase_d_download()
    after = docker_stats()
    result = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), "limits": limits, "latency": latency,
              "concurrency": ramp, "download": download,
              "resources": {"baseline": baseline, "mid": mid, "after": after}}
    (HERE / "perf-results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n[perf] 最慢 P95 TOP5：")
    for r in sorted(latency, key=lambda x: -(x["p95"] or 0))[:5]:
        print(f"  {r['name']:<14} p95={r['p95']}ms p99={r['p99']}ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
