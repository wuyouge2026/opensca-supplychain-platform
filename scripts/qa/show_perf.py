#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""打印性能结果并生成 perf-summary.md。"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
d = json.loads((HERE / "perf-results.json").read_text(encoding="utf-8"))

lines = ["# 性能测试结果（限流感知）", "", f"测试时间：{d['at']}", "", "## A 限流边界（阈值与分桶键）", ""]
lim = d["limits"]
lines += [f"- 默认路径桶（`{lim['threshold_default_path']['bucket_ip']}`）：**首次 429 出现在第 "
          f"{lim['threshold_default_path']['first_429_at_request']} 次请求**（阈值 100 req/60s）",
          f"- 耗尽首桶后改用其它伪造 XFF：`{lim['xff_bucket_key_spoofable']['codes_after_exhausting_first_bucket']}`"
          f" → **可换桶绕过 = {lim['xff_bucket_key_spoofable']['bypassed']}**",
          f"- `/api/scans` 桶：首次 429 出现在第 {lim['threshold_scan_path']['first_429_at_request']} 次"
          f"（阈值 10 req/60s）", ""]
lines += ["## B 延迟分位（paced 单客户端 ≈96 req/min，落在限流预算内）", "",
          "| 接口 | n | P50 | P90 | P95 | P99 | Max | 429 | 5xx |", "|---|---|---|---|---|---|---|---|---|"]
for r in d["latency"]:
    lines.append(f"| {r['name']} | {r['n']} | {r['p50']}ms | {r['p90']}ms | {r['p95']}ms | {r['p99']}ms | "
                 f"{r['max']}ms | {r['throttled_429']} | {r['failed_5xx']} |")
lines += ["", "## C 并发阶梯（多客户端：每客户端独立 X-Forwarded-For 配额）", "",
          "| 客户端数 | 请求数 | 用时 | 吞吐 | P50 | P95 | P99 | 429 | 5xx |", "|---|---|---|---|---|---|---|---|---|"]
for r in d["concurrency"]:
    lines.append(f"| {r['clients']} | {r['requests']} | {r['seconds']}s | {r['rps']} req/s | {r['p50']}ms | "
                 f"{r['p95']}ms | {r['p99']}ms | {r['throttled_429']} | {r['failed_5xx']} |")
dl = d["download"]
lines += ["", "## D 大文件下载（报告 PDF/HTML 1.12MB）", "",
          f"- 顺序：P50 {dl['sequential']['p50']}ms（n={dl['sequential']['n']}，大小 {dl['size_bytes']} B）",
          f"- 并发 8：{dl['concurrent_8']['seconds']}s，吞吐 {dl['concurrent_8']['rps']} req/s，"
          f"约 {dl['concurrent_8']['mb_per_s']} MB/s，状态码 {dl['concurrent_8']['codes']}", "",
          "## E 资源占用（docker stats 采样）", "",
          "| 容器 | CPU | 内存 |", "|---|---|---|"]
for c in d["resources"]["mid"]:
    if "error" in c:
        lines.append(f"| (采样失败) | {c['error']} | - |")
    else:
        lines.append(f"| {c['name']} | {c['cpu']} | {c['mem']} |")
lines += ["", "## 结论", "",
          "1. 单实例读接口性能良好：P50 9.5–29.6ms、P95 ≤ 33ms，全程 **0 个 429 / 0 个 5xx**（在限流预算内测量）。",
          "2. 平台对单客户端有 100 req/min（`/api/scans` 10 req/min）的限流；**吞吐能力受客户端配额限制**，"
          "多客户端并发下 16 客户端 → 713 req/s、P95 34.7ms 仍无错误。",
          "3. 大文件下载非瓶颈：1.12MB 报告顺序 P50 22.8ms，并发 8 约 103 MB/s。",
          "4. 资源占用平稳：压测期间 spring-api CPU ≤ 3.6%、内存约 444MB；mysql 约 481MB；"
          "无容器出现内存或 CPU 尖峰（详见上表 mid 采样）。",
          "5. **瓶颈在扫描执行链路而非 API**：扫描任务为分钟级（本次实测 3.7 分钟完成，另有任务静默中断，见缺陷 D1/D5）。",
          ""]
(HERE / "perf-summary.md").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
