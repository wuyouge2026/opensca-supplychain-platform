#!/usr/bin/env python3
"""一次性回填：把历史扫描任务的明细（report.json）重新入一次库。

背景
----
2026-12-08 巡检发现入库链路有两层缺陷（详见 docs/platform-defect-audit-20261208.md）：

1. 入库层：去重键按 ``project_id``，而临时扫描的 ``project_id`` 全是 NULL，
   ``<=> NULL`` 会命中其它任务的历史风险，新任务的发现被整体判为"重复"跳过；
2. 查询层：列表查询一律叠加 ``project_id IN (SELECT id FROM project ...)``，
   对 NULL 项目恒假，即使入库成功也查不出来。

修复只对**新扫描**生效，历史任务的 finding 行仍是空的或残缺的。
本脚本调用 ``POST /api/scans/{id}/reingest``（与回调共用同一段入库代码）
把历史任务按 MinIO 里的 report.json 重放一遍。

用法
----
    # 预演：只统计会处理哪些任务，不发写请求
    python scripts/ops/backfill_findings.py --dry-run

    # 实际执行（默认从环境变量读账号密码）
    OPENSCA_ADMIN_USERNAME=admin OPENSCA_ADMIN_PASSWORD=*** \
        python scripts/ops/backfill_findings.py

    # 指定后端与并发
    python scripts/ops/backfill_findings.py --base-url http://127.0.0.1:9000

只处理 status=COMPLETED 且报告中含 ``/report.json`` 的任务——没有明细的任务
重放也拿不到数据，直接跳过并计入统计。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request


def _request(base_url: str, path: str, method: str = "GET", token: str | None = None,
             body: dict | None = None, timeout: int = 120):
    url = base_url.rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json; charset=utf-8")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    return json.loads(raw) if raw.strip() else None


def _request_with_retry(base_url: str, path: str, method: str, token: str,
                        attempts: int = 3, wait_seconds: int = 61):
    """遇到 429 时等待一个限流窗口再重试。

    平台有全局接口限流（/api/scans 前缀每 IP 每分钟有限次），回填是批量调用，
    不重试会把"被限流"误报成"回填失败"。
    """
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return _request(base_url, path, method=method, token=token)
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code != 429 or attempt == attempts:
                raise
            print(f"    触发限流（429），{wait_seconds}s 后重试（第 {attempt}/{attempts - 1} 次）")
            time.sleep(wait_seconds)
    raise last_error  # pragma: no cover


def login(base_url: str, username: str, password: str) -> str:
    payload = {"username": username, "password": password}
    result = _request(base_url, "/api/auth/login", method="POST", body=payload)
    token = (result or {}).get("token")
    if not token:
        raise SystemExit("登录失败：响应里没有 token")
    return token


def list_all_tasks(base_url: str, token: str, page_size: int = 200) -> list[dict]:
    tasks: list[dict] = []
    offset = 0
    while True:
        chunk = _request(
            base_url, f"/api/scans?limit={page_size}&offset={offset}", token=token) or []
        tasks.extend(chunk)
        if len(chunk) < page_size:
            break
        offset += page_size
    return tasks


def has_report_json(task: dict) -> bool:
    for key in task.get("reportObjectKeys") or []:
        if isinstance(key, str) and (key.endswith("/report.json") or key == "report.json"):
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="历史扫描任务明细回填")
    parser.add_argument("--base-url", default=os.environ.get("OPENSCA_API_BASE", "http://127.0.0.1:9000"))
    parser.add_argument("--username", default=os.environ.get("OPENSCA_ADMIN_USERNAME", "admin"))
    parser.add_argument("--password", default=os.environ.get("OPENSCA_ADMIN_PASSWORD", ""))
    parser.add_argument("--dry-run", action="store_true", help="只列出将处理的任务，不写入")
    parser.add_argument("--interval", type=float, default=0.8,
                        help="任务之间的间隔秒数（默认 0.8，避免触发接口限流）")
    parser.add_argument("--task-id", type=int, action="append", help="只处理指定任务（可重复）")
    args = parser.parse_args()

    if not args.password and not args.dry_run:
        raise SystemExit("缺少密码：用 --password 或 OPENSCA_ADMIN_PASSWORD 提供")

    token = None if args.dry_run else login(args.base_url, args.username, args.password)
    tasks = list_all_tasks(args.base_url, token) if token else []

    if args.dry_run:
        # 预演也要任务清单，用一个只读登录（不写库）
        token = login(args.base_url, args.username, args.password)
        tasks = list_all_tasks(args.base_url, token)

    targets = [t for t in tasks if t.get("status") == "COMPLETED"]
    if args.task_id:
        wanted = set(args.task_id)
        targets = [t for t in targets if t.get("id") in wanted]

    with_report = [t for t in targets if has_report_json(t)]
    without_report = [t for t in targets if not has_report_json(t)]

    print(f"任务总数 {len(tasks)}，COMPLETED {len(targets)}，"
          f"其中含 report.json {len(with_report)}，缺明细 {len(without_report)}（跳过）")
    if args.dry_run:
        for t in with_report:
            print(f"  [dry-run] 将重放任务 {t['id']}  {t.get('sourceObjectName') or t.get('projectName')}")
        return 0

    ok = failed = total_ingested = 0
    for task in with_report:
        task_id = task["id"]
        try:
            result = _request_with_retry(
                args.base_url, f"/api/scans/{task_id}/reingest", "POST", token) or {}
            ingested = int(result.get("ingested") or 0)
            total_ingested += ingested
            ok += 1
            print(f"  任务 {task_id}: 入库 {ingested} 条")
        except urllib.error.HTTPError as exc:
            failed += 1
            detail = exc.read().decode("utf-8", "replace")[:200]
            print(f"  任务 {task_id}: 失败 HTTP {exc.code} {detail}")
        except Exception as exc:  # noqa: BLE001 —— 单个任务失败不阻断整体回填
            failed += 1
            print(f"  任务 {task_id}: 失败 {exc}")
        finally:
            if args.interval > 0:
                time.sleep(args.interval)

    print(f"\n完成：成功 {ok} 个任务，失败 {failed} 个，累计写入/改挂 {total_ingested} 条")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
