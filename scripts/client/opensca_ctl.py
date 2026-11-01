#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenSCA 平台客户端 CLI（G-07）：CI/CD 与脚本化集成的官方入口。

为什么需要：平台此前只有 REST API，没有可分发的客户端——CI 里自己拼 multipart、
轮询、下载是每个集成方重复踩坑。本 CLI 提供四条命令：

  login-check   验证地址与凭据
  scan          发起扫描（上传制品或按仓库 URL），可 --wait 至终态
  reports       列出某次扫描的报告
  download      下载报告
  gate          扫描 + 等待 + 严重级别门禁（超阈值退出码 1，供 CI 拦截合并）

约定：
  - 仅依赖标准库（Python 3.9+），单文件可分发；
  - 凭据从环境变量读取（OPENSCA_USERNAME / OPENSCA_PASSWORD），绝不写入命令行参数；
  - 所有输出不含凭据，可直接进 CI 日志。

用法示例：
  export OPENSCA_BASE_URL=http://opensca.example.com
  export OPENSCA_USERNAME=ci-bot OPENSCA_PASSWORD=***
  opensca_ctl.py gate --repo https://gitlab.com/foo/bar.git --fail-on high --max 0
  opensca_ctl.py scan --file target/app.zip --project my-app --wait
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile

DEFAULT_BASE = os.environ.get("OPENSCA_BASE_URL", "http://127.0.0.1:8080")
TERMINAL = {"COMPLETED", "FAILED", "CANCELLED"}


class Client:
    def __init__(self, base: str, username: str, password: str):
        self.base = base.rstrip("/")
        self.username = username
        self.password = password
        self.token = ""

    def _req(self, method: str, path: str, data=None, headers=None, timeout=120, raw=False):
        req = urllib.request.Request(self.base + path, data=data, method=method)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
                return (resp.status, body if raw else body)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def login(self) -> bool:
        st, body = self._req("POST", "/api/auth/login", data=json.dumps({
            "username": self.username, "password": self.password,
        }).encode(), headers={"Content-Type": "application/json"})
        if st == 200:
            self.token = (json.loads(body) or {}).get("token", "")
        return st == 200 and bool(self.token)

    def create_scan(self, *, file_path: str = "", repo_url: str = "",
                    project_name: str = "", project_id: str = "",
                    formats: str = "json,html,cyclonedx", extra: dict | None = None) -> dict:
        fields = {"formats": formats, "reportTemplate": "default"}
        if project_id:
            fields["projectId"] = project_id
        if project_name:
            fields["projectName"] = project_name
        for k, v in (extra or {}).items():
            fields[k] = str(v)
        if repo_url:
            fields["repoUrl"] = repo_url
            data, boundary = _form(fields, None, None, None)
        elif file_path:
            with open(file_path, "rb") as f:
                content = f.read()
            data, boundary = _form(fields, "file", os.path.basename(file_path), content)
        else:
            raise SystemExit("scan 需要 --file 或 --repo 之一")
        st, body = self._req("POST", "/api/scans", data=data, headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}"}, timeout=300)
        return {"status": st, "task": _json(body)}

    def get_scan(self, task_id: str) -> dict:
        st, body = self._req("GET", f"/api/scans/{task_id}")
        return {"status": st, "task": _json(body)}

    def wait_scan(self, task_id: str, timeout_s: int = 1800, poll_s: int = 6) -> dict:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            r = self.get_scan(task_id)
            task = r["task"] or {}
            if (task.get("status") or "") in TERMINAL:
                return r
            time.sleep(poll_s)
        return {"status": 0, "task": {"status": "TIMEOUT"}}

    def reports(self, task_id: str) -> dict:
        st, body = self._req("GET", f"/api/reports?scanTaskId={task_id}")
        return {"status": st, "reports": _json(body) or []}

    def download(self, report_id: str, out_path: str) -> int:
        st, body = self._req("GET", f"/api/reports/{report_id}/download", raw=True, timeout=600)
        if st != 200:
            print(f"[download] HTTP {st}", file=sys.stderr)
            return 2
        with open(out_path, "wb") as f:
            f.write(body)
        print(f"[download] {out_path} ({len(body)} bytes)")
        return 0


def _json(body):
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _form(fields: dict, file_field: str | None, filename: str | None, content: bytes | None):
    b = "----opensca-cli-" + uuid.uuid4().hex
    buf = io.BytesIO()
    for k, v in fields.items():
        buf.write(f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    if file_field and content is not None:
        buf.write(f"--{b}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\n".encode())
        buf.write(b"Content-Type: application/octet-stream\r\n\r\n")
        buf.write(content)
        buf.write(f"\r\n--{b}--\r\n".encode())
    else:
        buf.write(f"--{b}--\r\n".encode())
    return buf.getvalue(), b


def _severity_counts(task: dict) -> dict[str, int]:
    summary = (task or {}).get("summary") or {}
    by_sev = summary.get("bySeverity") or {}
    return {k.lower(): int(v) for k, v in by_sev.items() if isinstance(v, (int, float))}


def cmd_gate(client: Client, args) -> int:
    """CI 门禁：扫描 → 等待 → 严重级别阈值判定（超限 exit 1）。"""
    r = client.create_scan(file_path=args.file, repo_url=args.repo,
                           project_name=args.project, extra=args.extra)
    if r["status"] != 200:
        print(f"[gate] 扫描发起失败 HTTP {r['status']}: {str(r['task'])[:200]}", file=sys.stderr)
        return 2
    task = r["task"] or {}
    tid = str(task.get("id"))
    print(f"[gate] 扫描任务 #{tid} 已创建，等待完成…", flush=True)
    r = client.wait_scan(tid, timeout_s=args.timeout)
    task = r["task"] or {}
    status = task.get("status")
    print(f"[gate] 任务 #{tid} 终态: {status}")
    if status != "COMPLETED":
        return 2
    counts = _severity_counts(task)
    print("[gate] 严重级别分布:", json.dumps(counts, ensure_ascii=False))
    limit = int(args.max)
    level = (args.fail_on or "high").lower()
    order = ["critical", "high", "medium", "low"]
    over = {}
    for sev in order[: order.index(level) + 1]:
        n = counts.get(sev, 0)
        if n > limit:
            over[sev] = n
    if over:
        print(f"[gate] 超过门禁阈值（>{level}>{limit}）：{json.dumps(over)} —— 拦截", file=sys.stderr)
        return 1
    print("[gate] 通过")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="OpenSCA 平台客户端 CLI")
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--username", default=os.environ.get("OPENSCA_USERNAME", ""))
    ap.add_argument("--password", default=os.environ.get("OPENSCA_PASSWORD", ""))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("login-check")

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("--file", default="")
    p_scan.add_argument("--repo", default="")
    p_scan.add_argument("--project", default="")
    p_scan.add_argument("--project-id", dest="project_id", default="")
    p_scan.add_argument("--formats", default="json,html,cyclonedx")
    p_scan.add_argument("--wait", action="store_true")
    p_scan.add_argument("--timeout", type=int, default=1800)
    p_scan.add_argument("--extra", default="{}")

    p_rep = sub.add_parser("reports")
    p_rep.add_argument("--scan-id", dest="scan_id", required=True)

    p_dl = sub.add_parser("download")
    p_dl.add_argument("--report-id", dest="report_id", required=True)
    p_dl.add_argument("-o", "--out", required=True)

    p_gate = sub.add_parser("gate")
    p_gate.add_argument("--file", default="")
    p_gate.add_argument("--repo", default="")
    p_gate.add_argument("--project", default="")
    p_gate.add_argument("--fail-on", dest="fail_on", default="high",
                        choices=["critical", "high", "medium", "low"])
    p_gate.add_argument("--max", type=int, default=0, help="允许的最大发现数（含 fail-on 及以上级别）")
    p_gate.add_argument("--timeout", type=int, default=1800)

    args = ap.parse_args()
    client = Client(args.base, args.username, args.password)
    if not client.login():
        print("[auth] 登录失败：请检查 OPENSCA_BASE_URL/USERNAME/PASSWORD", file=sys.stderr)
        return 2

    if args.cmd == "login-check":
        print("[auth] OK")
        return 0
    if args.cmd == "scan":
        r = client.create_scan(file_path=args.file, repo_url=args.repo,
                               project_name=args.project, project_id=args.project_id,
                               formats=args.formats, extra=json.loads(args.extra or "{}"))
        print(json.dumps(r["task"], ensure_ascii=False, indent=1)[:800])
        if args.wait and r["status"] == 200:
            tid = str((r["task"] or {}).get("id"))
            r = client.wait_scan(tid, timeout_s=args.timeout)
            print("终态:", (r["task"] or {}).get("status"))
            return 0 if (r["task"] or {}).get("status") == "COMPLETED" else 1
        return 0 if r["status"] == 200 else 2
    if args.cmd == "reports":
        r = client.reports(args.scan_id)
        print(json.dumps(r["reports"], ensure_ascii=False, indent=1)[:2000])
        return 0 if r["status"] == 200 else 2
    if args.cmd == "download":
        return client.download(args.report_id, args.out)
    if args.cmd == "gate":
        return cmd_gate(client, args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
