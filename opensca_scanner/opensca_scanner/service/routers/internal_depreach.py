"""DepReach 可达性分析内部端点（供 opensca-go 扫描阶段调用）。

为什么放在 opensca-ai sidecar 而不是 Go 主服务：
  - DepReach 是 Python 包（depreach 0.2.0 + appthreat-vulnerability-db 的 VDB），
    Go 主服务只通过 HTTP 适配，不重新实现静态调用图/可达性分析（design.md 决策 D-3）；
  - 两侧共享 `opensca-data:/app/data` 卷：Go 把扫描工作目录设在
    `/app/data/scan-work`（`OPENSCA_GO_SCAN_WORK_ROOT`），本端点按 `OPENSCA_DEPREACH_WORK_ROOT`
    校验 `project_path` 必须落在该目录内，避免任意路径读取；
  - 实际执行放在独立子进程（`depreach_bridge.py`）：DepReach 会向 stdout 输出 logo/表格、
    并在 CWD 下写 `reports/<project>/` 与 `depreach.log`；子进程 + 临时 CWD 隔离，
    超时可杀，且不污染 sidecar 自身进程。

返回契约（X-Internal-Token 保护）：
  请求: {"project_path": "/app/data/scan-work/...", "depreach_path": "...", "jobs": 6,
         "timeout_seconds": 0}
  响应: {"findings": [<标准化发现>], "skipped_reason": "", "elapsed_ms": 123}
  - 任何“无法分析”的情况（非 Python 项目 / VDB 缺失 / 超时 / 模块不可用）都通过
    skipped_reason 如实返回，不抛 500：与 Python DepreachStage 的降级语义一致。
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/depreach",
    tags=["internal-depreach"],
    dependencies=[Depends(require_internal_token)],
)

_DEFAULT_WORK_ROOT = "/app/data/scan-work"
_DEFAULT_MODULE_ROOTS = [
    "/usr/local/lib/python3.13/site-packages",
    "/usr/local/lib/python3.12/site-packages",
    "/usr/local/lib/python3.11/site-packages",
    "/usr/lib/python3/dist-packages",
    "/app",
]


class DepReachScanRequest(BaseModel):
    """DepReach 扫描请求。"""

    project_path: str = Field(..., min_length=1, max_length=4096)
    depreach_path: str = Field(default="", max_length=4096)
    jobs: int = Field(default=0, ge=0, le=64)
    timeout_seconds: int = Field(default=0, ge=0, le=7200)


def _env_list(name: str, defaults: list[str]) -> list[str]:
    raw = (os.environ.get(name) or "").strip()
    # 兼容逗号 / 分号 / 路径列表分隔符（Linux 下 os.pathsep 为 ":"，如 /app:/usr/local/...）。
    sep = os.pathsep if os.pathsep not in {",", ";"} else ";"
    normalized = raw.replace(";", ",").replace(sep, ",")
    entries = [part.strip() for part in normalized.split(",") if part.strip()]
    if not entries:
        entries = list(defaults)
    entries.append(".")
    return entries


def _real_path(path: str) -> str:
    """解析真实绝对路径（对尚不存在的末尾做尽力而为的归一化）。"""
    return os.path.realpath(os.path.abspath(path))


def _assert_within(path: str, roots: list[str], message: str) -> None:
    real = _real_path(path)
    for root in roots:
        root_real = _real_path(root)
        if real == root_real or real.startswith(root_real + os.sep):
            return
    raise HTTPException(status_code=400, detail=message)


def _resolve_timeout(requested: int) -> int:
    raw = requested or int(os.environ.get("OPENSCA_DEPREACH_TIMEOUT_SECONDS", "600") or "600")
    return max(30, min(int(raw), 1800))


def _skip_update_default() -> bool:
    raw = (os.environ.get("OPENSCA_DEPREACH_SKIP_UPDATE") or "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _tail(text: str, limit: int = 400) -> str:
    text = (text or "").strip()
    return text[-limit:] if len(text) > limit else text


@router.post("/scan")
def scan_depreach(payload: DepReachScanRequest) -> dict[str, Any]:
    """在受限工作目录内执行 DepReach，返回标准化发现或可读的降级原因。"""
    work_root = os.environ.get("OPENSCA_DEPREACH_WORK_ROOT", _DEFAULT_WORK_ROOT)
    _assert_within(payload.project_path, [work_root], "project_path 不在允许的扫描工作目录内")
    project = _real_path(payload.project_path)
    if not os.path.isdir(project):
        raise HTTPException(status_code=400, detail=f"project_path 不存在或不是目录: {payload.project_path}")

    depreach_path = (payload.depreach_path or "").strip()
    if depreach_path:
        _assert_within(
            depreach_path,
            _env_list("OPENSCA_MODULE_ROOTS", _DEFAULT_MODULE_ROOTS),
            "depreach_path 不在允许的模块根目录内",
        )
        if not os.path.exists(depreach_path):
            return {
                "findings": [],
                "skipped_reason": f"DepReach 模块不可用: {depreach_path} 不存在",
                "elapsed_ms": 0,
            }

    jobs = payload.jobs if payload.jobs > 0 else 6
    timeout = _resolve_timeout(payload.timeout_seconds)
    started = time.time()

    with tempfile.TemporaryDirectory(prefix="depreach-run-") as tmp:
        out_path = Path(tmp) / "bridge_result.json"
        cmd = [
            sys.executable,
            "-m",
            "opensca_scanner.service.depreach_bridge",
            "--project",
            project,
            "--out",
            str(out_path),
            "--jobs",
            str(min(jobs, 16)),
        ]
        if depreach_path:
            cmd += ["--depreach-path", depreach_path]
        if _skip_update_default():
            cmd.append("--skip-update")
        env = os.environ.copy()
        pythonpath = env.get("PYTHONPATH", "")
        if "/app" not in [part for part in pythonpath.split(os.pathsep) if part]:
            env["PYTHONPATH"] = f"/app{os.pathsep}{pythonpath}" if pythonpath else "/app"
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            elapsed_ms = int((time.time() - started) * 1000)
            logger.warning("DepReach 扫描超时: project=%s timeout=%ss", project, timeout)
            return {
                "findings": [],
                "skipped_reason": f"DepReach 可达性分析超时（{timeout}s），本次结果不含可达性数据",
                "elapsed_ms": elapsed_ms,
            }
        except Exception as exc:  # noqa: BLE001 - 桥接启动失败按降级原因返回
            elapsed_ms = int((time.time() - started) * 1000)
            logger.warning("DepReach 桥接启动失败: %s", exc)
            return {
                "findings": [],
                "skipped_reason": f"DepReach 桥接启动失败: {exc}",
                "elapsed_ms": elapsed_ms,
            }

        if out_path.is_file():
            try:
                data = json.loads(out_path.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                data = {"findings": [], "skipped_reason": f"DepReach 桥接结果解析失败: {exc}"}
        else:
            detail = _tail(proc.stderr or proc.stdout or "")
            data = {
                "findings": [],
                "skipped_reason": f"DepReach 桥接异常退出（code={proc.returncode}）: {detail or '无输出'}",
            }

    findings = data.get("findings")
    if not isinstance(findings, list):
        findings = []
    skipped_reason = str(data.get("skipped_reason") or "")
    elapsed_ms = int(data.get("elapsed_ms") or int((time.time() - started) * 1000))
    logger.info(
        "DepReach 扫描完成: project=%s findings=%d skipped=%s elapsed_ms=%d",
        project,
        len(findings),
        bool(skipped_reason),
        elapsed_ms,
    )
    return {"findings": findings, "skipped_reason": skipped_reason, "elapsed_ms": elapsed_ms}
