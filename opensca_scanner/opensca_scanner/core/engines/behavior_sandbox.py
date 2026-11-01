#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""安装脚本行为沙箱（R-03）。

为什么需要：typosquat/恶意包的静态信号之外，Socket/Endor 类工具的核心是
**行为信号** —— install 脚本在安装期到底做了什么（外联、下载执行、动哪些文件）。
本模块提供一个**无内核依赖的最小沙箱**（无需 eBPF/内核模块，纯用户态）：

  1. 内置 HTTP 代理监听器：给子进程注入 http_proxy/https_proxy 环境变量，
     忠实记录所有经过代理的请求行（外联主机/路径/UA）；直连 IP 的流量抓不到
     （如实标注为 best-effort，方案边界见下）；
  2. 文件系统快照：执行前后对工作目录做清单 diff（新建/修改/删除）；
  3. 结论：network_contacted / files_touched / exit_code，供防火墙与报告消费。

边界（如实声明，对比 Socket 的差距）：
  - 只能观测「遵守代理环境变量的」HTTP(S) 流量；直连 socket/TLS with own CA、
    DNS 隧道等逃逸手段**不可见** —— 这是用户态沙箱与 eBPF 的本质差距；
  - 每次只跑一个脚本（串行），超时强杀；
  - 仅供分析，不要在真实凭据环境下运行不可信脚本。
"""
from __future__ import annotations

import os
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class _LoggingProxyHandler(BaseHTTPRequestHandler):
    """把请求行记录到共享列表，然后以 502 回应（沙箱场景不需要真转发）。"""

    server_version = "OpenScaBehaviorProxy/1.0"

    def _log(self):
        self.server.behavior_log.append({
            "host": self.headers.get("Host", ""),
            "line": self.requestline,
            "user_agent": self.headers.get("User-Agent", ""),
            "time": time.strftime("%H:%M:%S"),
        })

    def do_GET(self):
        self._log()
        self.send_response(502)
        self.end_headers()

    do_POST = do_HEAD = do_PUT = do_DELETE = do_GET

    def do_CONNECT(self):
        # HTTPS CONNECT：记录目标主机（无法看内容——诚实标注）
        self.server.behavior_log.append({
            "host": self.path,
            "line": f"CONNECT {self.path}",
            "user_agent": self.headers.get("User-Agent", ""),
            "time": time.strftime("%H:%M:%S"),
        })
        self.send_response(502)
        self.end_headers()

    def log_message(self, *args):  # 静默默认日志
        return


class _LoggingProxy:
    """线程化代理服务器（select 端口由系统分配，用完即关）。"""

    def __init__(self):
        self.behavior_log: list[dict[str, str]] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _LoggingProxyHandler)
        self._server.behavior_log = self.behavior_log
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


class BehaviorSandbox:
    """安装脚本行为沙箱（串行、用户态、best-effort 网络 + 文件系统观测）。"""

    def __init__(self, timeout: int = 60):
        self.timeout = timeout

    def run(self, command: str, workdir: str | None = None,
            env_extra: dict[str, str] | None = None) -> dict[str, Any]:
        """在沙箱中执行一条 shell 命令并出具行为报告。

        Args:
            command: 安装脚本命令（如 ``npm postinstall`` 的脚本体）
            workdir: 脚本工作目录（缺省临时目录）
        """
        work = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="opensca-sandbox-"))
        work.mkdir(parents=True, exist_ok=True)
        before = self._snapshot(work)

        proxy = _LoggingProxy()
        proxy.start()
        env = dict(os.environ)
        env.update({
            "http_proxy": proxy.url,
            "https_proxy": proxy.url,
            "HTTP_PROXY": proxy.url,
            "HTTPS_PROXY": proxy.url,
            "no_proxy": "",
        })
        env.update(env_extra or {})

        exit_code = None
        timed_out = False
        try:
            proc = subprocess.run(
                command, shell=True, cwd=str(work), env=env,
                capture_output=True, text=True, timeout=self.timeout, check=False,
            )
            exit_code = proc.returncode
            stderr_tail = (proc.stderr or "")[-2000:]
        except subprocess.TimeoutExpired:
            timed_out = True
            stderr_tail = "TIMEOUT"
        finally:
            proxy.stop()
            time.sleep(0.1)  # 让代理线程日志落定

        after = self._snapshot(work)
        files_touched = sorted(
            (set(after) - set(before))
            | {p for p in (set(before) & set(after)) if before[p] != after[p]}
        )
        deleted = sorted(set(before) - set(after))
        network = [e for e in proxy.behavior_log if e.get("host")]

        return {
            "command": command,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "network_contacted": network,
            "network_flag": bool(network) or bool(timed_out),
            "files_touched": files_touched[:50],
            "files_deleted": deleted[:20],
            "stderr_tail": stderr_tail,
            "workdir": str(work),
            "limitations": "用户态 best-effort：直连 socket / 自带 CA 的 TLS / DNS 隧道不可见",
        }

    @staticmethod
    def _snapshot(root: Path) -> dict[str, int]:
        snap: dict[str, int] = {}
        for p in root.rglob("*"):
            try:
                if p.is_file():
                    snap[str(p.relative_to(root))] = p.stat().st_size
            except OSError:
                continue
        return snap

    @staticmethod
    def verdict(report: dict[str, Any]) -> dict[str, Any]:
        """行为报告 → 风险结论（防火墙/报告消费）。"""
        reasons: list[str] = []
        level = "clean"
        contacted_hosts = {e.get("host", "") for e in report.get("network_contacted", [])}
        contacted_hosts.discard("")
        if contacted_hosts:
            level = "suspicious"
            reasons.append(f"安装脚本尝试外联: {sorted(contacted_hosts)[:5]}")
        if report.get("timed_out"):
            level = "suspicious"
            reasons.append("脚本执行超时（可能存在挂起/死循环行为）")
        touched = report.get("files_touched") or []
        risky_files = [f for f in touched if any(
            f.endswith(s) for s in (".sh", ".exe", ".bat", ".dll", ".so", ".py"))]
        if risky_files:
            reasons.append(f"释放可执行/脚本文件: {risky_files[:5]}")
            if level == "clean":
                level = "review"
        if reasons:
            return {"level": level, "reasons": reasons,
                    "network_hosts": sorted(contacted_hosts)[:5]}
        return {"level": "clean", "reasons": [], "network_hosts": []}


def _probe():  # pragma: no cover —— 防退化
    return socket
