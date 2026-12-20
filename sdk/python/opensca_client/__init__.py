#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenSCA 平台 Python SDK（G-20）。

与 scripts/client/opensca_ctl.py 同源的库形态封装，供 CI 脚本、测试与第三方
集成 ``import`` 使用；仅依赖标准库。

    from opensca_client import OpenScaClient

    c = OpenScaClient("http://opensca.example.com", "ci-bot", "***")
    task = c.create_scan(file_path="app.zip", project="my-app").task
    result = c.wait_scan(task["id"])
    verdict = result["task"]["summary"].get("verdict", {}).get("level")  # pass|warn|block
"""
from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

TERMINAL = {"COMPLETED", "FAILED", "CANCELLED"}


class OpenScaError(RuntimeError):
    """平台调用失败（HTTP 非 2xx 或响应不可解析）。"""


class OpenScaClient:
    """平台 REST 客户端（同步、线程不安全——多线程各自实例化）。"""

    def __init__(self, base_url: str, username: str, password: str, timeout: int = 120):
        self.base = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.timeout = timeout
        self.token = ""

    # ── 基础请求 ────────────────────────────────────────────

    def _req(self, method: str, path: str, data: bytes | None = None,
             headers: dict[str, str] | None = None, timeout: int | None = None) -> tuple[int, bytes]:
        req = urllib.request.Request(self.base + path, data=data, method=method)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def login(self) -> "OpenScaClient":
        st, body = self._req("POST", "/api/auth/login", data=json.dumps({
            "username": self.username, "password": self.password,
        }).encode(), headers={"Content-Type": "application/json"})
        payload = _json(body) or {}
        if st != 200 or not payload.get("token"):
            raise OpenScaError(f"登录失败 HTTP {st}: {str(payload)[:200]}")
        self.token = payload["token"]
        return self

    def _authed(self) -> None:
        if not self.token:
            self.login()

    # ── 扫描 ────────────────────────────────────────────────

    def create_scan(self, *, file_path: str = "", repo_url: str = "",
                    project_id: int | None = None, project_name: str = "",
                    formats: str = "json,html,cyclonedx",
                    extra: dict[str, Any] | None = None) -> dict[str, Any]:
        """发起扫描；返回 {status, task}（task 为 ScanTask JSON）。"""
        self._authed()
        fields: dict[str, str] = {"formats": formats}
        if project_id is not None:
            fields["projectId"] = str(project_id)
        if project_name:
            fields["projectName"] = project_name
        for k, v in (extra or {}).items():
            fields[k] = str(v)
        if repo_url:
            # 仓库扫描是独立端点 POST /api/scans/repo（JSON），multipart /api/scans
            # 必填 file 字段，传 repoUrl 只会 400。
            payload: dict[str, Any] = {"repoUrl": repo_url, "formats": formats}
            if project_id is not None:
                payload["projectId"] = project_id
            if project_name:
                payload["projectName"] = project_name
            for k, v in (extra or {}).items():
                payload[k] = v
            st, body = self._req(
                "POST",
                "/api/scans/repo",
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"},
                timeout=300,
            )
            return {"status": st, "task": _json(body)}
        if file_path:
            with open(file_path, "rb") as f:
                content = f.read()
            filename = file_path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            data, boundary = _form(fields, "file", filename, content)
        else:
            raise OpenScaError("create_scan 需要 file_path 或 repo_url")
        st, body = self._req("POST", "/api/scans", data=data, headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}"}, timeout=300)
        return {"status": st, "task": _json(body)}

    def get_scan(self, task_id: int | str) -> dict[str, Any]:
        self._authed()
        st, body = self._req("GET", f"/api/scans/{task_id}")
        return {"status": st, "task": _json(body)}

    def wait_scan(self, task_id: int | str, timeout_s: int = 1800,
                  poll_s: int = 6) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            r = self.get_scan(task_id)
            status = ((r.get("task") or {}).get("status")) or ""
            if status in TERMINAL:
                return r
            time.sleep(poll_s)
        return {"status": 0, "task": {"status": "TIMEOUT"}}

    def verdict(self, task_id: int | str) -> dict[str, Any]:
        """取任务评价结论（pass|warn|block + 阈值与依据）。"""
        task = (self.get_scan(task_id).get("task") or {})
        return ((task.get("summary") or {}).get("verdict")) or {}

    # ── 报告 ────────────────────────────────────────────────

    def reports(self, task_id: int | str) -> list[dict[str, Any]]:
        self._authed()
        st, body = self._req("GET", f"/api/reports?scanTaskId={task_id}")
        return _json(body) or []

    def download_report(self, report_id: int | str, out_path: str) -> str:
        self._authed()
        st, body = self._req("GET", f"/api/reports/{report_id}/download", timeout=600)
        if st != 200:
            raise OpenScaError(f"报告下载失败 HTTP {st}")
        with open(out_path, "wb") as f:
            f.write(body)
        return out_path


def _json(body: bytes) -> Any:
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _form(fields: dict[str, str], file_field: str | None,
          filename: str | None, content: bytes | None) -> tuple[bytes, str]:
    b = "----opensca-sdk-" + uuid.uuid4().hex
    buf = io.BytesIO()
    for k, v in fields.items():
        buf.write(f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    if file_field and content is not None:
        buf.write(f"--{b}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
                  f"filename=\"{filename}\"\r\n".encode())
        buf.write(b"Content-Type: application/octet-stream\r\n\r\n")
        buf.write(content)
        buf.write(f"\r\n--{b}--\r\n".encode())
    else:
        buf.write(f"--{b}--\r\n".encode())
    return buf.getvalue(), b
