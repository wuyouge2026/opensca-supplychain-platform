"""Internal scanner API for orchestrating Dockerized scan workers."""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from opensca_scanner.core.scan_guard import (
    UnsafeInputError,
    assert_safe_outbound_url,
    validate_scan_request_paths,
)
from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.scanner_models import (
    ScannerCapabilitiesResponse,
    ScannerTaskCreateRequest,
    ScannerTaskResponse,
    ScannerTaskStatusResponse,
)
from opensca_scanner.service.scanner_runtime import ScannerRuntime, ScannerTaskResult

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/scanner",
    tags=["scanner"],
    # 内部接口统一要求服务间凭据（fail-closed）；不接受匿名与普通用户凭据
    dependencies=[Depends(require_internal_token)],
)


class _ScannerRegistry:
    def __init__(self) -> None:
        self.tasks: dict[str, dict[str, Any]] = {}
        self._runtime: ScannerRuntime | None = None

    @property
    def runtime(self) -> ScannerRuntime:
        if self._runtime is None:
            self._runtime = ScannerRuntime()
        return self._runtime

    def create_task(self, req: ScannerTaskCreateRequest) -> dict[str, Any]:
        scanner_task_id = uuid.uuid4().hex[:16]
        task = {
            "scanner_task_id": scanner_task_id,
            "business_task_id": req.business_task_id,
            "status": "queued",
            "progress": 0,
            "request": req.model_dump(),
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "summary": {},
            "result_object_key": "",
            "report_object_keys": [],
            "error": "",
        }
        self.tasks[scanner_task_id] = task
        return task

    def update_task(self, scanner_task_id: str, **updates: Any) -> dict[str, Any]:
        if scanner_task_id not in self.tasks:
            raise KeyError(scanner_task_id)
        self.tasks[scanner_task_id].update(updates)
        self.tasks[scanner_task_id]["updated_at"] = datetime.now().isoformat()
        return self.tasks[scanner_task_id]

    def get_task(self, scanner_task_id: str) -> dict[str, Any] | None:
        task = self.tasks.get(scanner_task_id)
        return dict(task) if task else None


_REGISTRY = _ScannerRegistry()


def _execute_task(scanner_task_id: str) -> None:
    task = _REGISTRY.tasks.get(scanner_task_id)
    if not task:
        return
    req = ScannerTaskCreateRequest(**task["request"])
    heartbeat = _start_progress_heartbeat(req, scanner_task_id)
    try:
        _REGISTRY.update_task(scanner_task_id, status="running", progress=10)
        # 立即上报一次 RUNNING：否则后端只在终态回调时才更新状态，界面全程显示「排队中」（缺陷 D5）
        _notify_callback(req, scanner_task_id, _REGISTRY.tasks[scanner_task_id])
        result: ScannerTaskResult = _REGISTRY.runtime.run_task(req)
        _REGISTRY.update_task(
            scanner_task_id,
            status=result.status,
            progress=100,
            summary=result.summary,
            result_object_key=result.result_object_key,
            report_object_keys=result.report_object_keys,
            error=result.error,
        )
        _stop_progress_heartbeat(heartbeat)
        _notify_callback(req, scanner_task_id, _REGISTRY.tasks[scanner_task_id])
    except Exception as exc:
        logger.exception("Scanner task failed: %s", scanner_task_id)
        _stop_progress_heartbeat(heartbeat)
        _REGISTRY.update_task(
            scanner_task_id,
            status="failed",
            progress=100,
            error=str(exc),
        )
        _notify_callback(req, scanner_task_id, _REGISTRY.tasks[scanner_task_id])


def _notify_callback(
    req: ScannerTaskCreateRequest,
    scanner_task_id: str,
    task: dict[str, Any],
) -> None:
    if not req.callback_url:
        return
    payload = {
        "businessTaskId": req.business_task_id,
        "scannerTaskId": scanner_task_id,
        "status": task.get("status", ""),
        # 进度用于让后端把「进行中」也落库（修复 D5：否则界面全程显示「排队中」）
        "progress": int(task.get("progress", 0) or 0),
        "summary": task.get("summary", {}),
        "resultObjectKey": task.get("result_object_key", ""),
        "reportObjectKeys": task.get("report_object_keys", []),
        "error": task.get("error", ""),
    }
    headers: dict[str, str] = {}
    internal_token = (os.environ.get("OPENSCA_INTERNAL_TOKEN") or "").strip()
    if internal_token:
        # 回调目标是已通过出站白名单校验的受信内部服务，携带服务间凭据
        # （后端 /api/internal/** 已改为 fail-closed，不带凭据会被拒）
        headers["X-Internal-Token"] = internal_token
    try:
        import httpx

        with httpx.Client(timeout=10.0) as client:
            response = client.post(req.callback_url, json=payload, headers=headers)
            response.raise_for_status()
    except Exception:
        logger.exception("Scanner callback failed: %s url=%s", scanner_task_id, req.callback_url)


# 引擎二进制候选路径（容器内实际安装位置）。
# Windows 二进制（/opt/opensca/windows/opensca-cli）在 Linux 容器里跑不了，故意不列。
_ENGINE_BINARIES = (
    ("opensca-cli", ("/opt/opensca/bin/opensca-cli",)),
    ("trivy", ("/usr/local/bin/trivy",)),
    ("semgrep", ("/usr/local/bin/semgrep",)),
    ("osv-scanner", ("/usr/local/bin/osv-scanner",)),
    ("jelly", ("/opt/jelly/bin/jelly",)),
    ("guarddog", ("/usr/local/bin/guarddog",)),
)
# 真 OpenSCA CLI 是几十 MB 的 Go 二进制；仓库里 docker/cli/opensca-cli 只是几 KB 的说明性 shim。
_MIN_REAL_CLI_BYTES = 1024 * 1024


def probe_engine_binaries() -> list[dict]:
    """探测引擎二进制的运行期可用性（供工具总览页做状态运行时推导）。

    为什么需要：页面原先用手写 status（ready/configured/pending），出现过
    “页面写 ready、实际核心 SCA 走 demo 数据”的对不上。这里返回运行期事实，
    并区分“存在”与“真实可用”（占位 shim 记为 real=false）。

    Returns:
        [{name, path, present, real, sizeBytes}]
    """
    probed: list[dict] = []
    for name, candidates in _ENGINE_BINARIES:
        found = next((p for p in candidates if os.path.isfile(p)), "")
        size = os.path.getsize(found) if found else 0
        probed.append({
            "name": name,
            "path": found,
            "present": bool(found),
            # shim 判据：能存在 ≠ 真实引擎；opensca-cli 小于阈值一律当未接入
            "real": bool(found) and (size >= _MIN_REAL_CLI_BYTES or name != "opensca-cli"),
            "sizeBytes": size,
        })
    return probed
_HEARTBEAT_INTERVAL_SECONDS = float(os.environ.get("OPENSCA_SCAN_HEARTBEAT_SECONDS", "20"))
_HEARTBEAT_MAX_PROGRESS = 90


def _start_progress_heartbeat(
    req: ScannerTaskCreateRequest,
    scanner_task_id: str,
) -> Any:
    """启动进度心跳线程，返回用于停止的 Event。

    为什么要心跳（缺陷 D5/D1）：扫描是分钟级任务，若只在终态回调，后端与界面无法区分
    「正在扫描」与「引擎已中断」；后端又依据 updated_at 判定陈旧任务，没有心跳时正常的长扫描
    会被误判。心跳每隔几秒推进进度并回传，等价于一次带业务含义的存活确认。
    """
    import threading

    stop = threading.Event()

    def beat() -> None:
        progress = 10
        while not stop.wait(_HEARTBEAT_INTERVAL_SECONDS):
            progress = min(_HEARTBEAT_MAX_PROGRESS, progress + 10)
            task = _REGISTRY.tasks.get(scanner_task_id)
            if not task or task.get("status") != "running":
                return
            _REGISTRY.update_task(scanner_task_id, progress=progress)
            _notify_callback(req, scanner_task_id, _REGISTRY.tasks[scanner_task_id])

    threading.Thread(target=beat, name=f"scan-hb-{scanner_task_id}", daemon=True).start()
    return stop


def _stop_progress_heartbeat(stop: Any) -> None:
    """停止进度心跳（幂等）。"""
    if stop is not None:
        stop.set()


@router.get("/health", response_model=ScannerCapabilitiesResponse)
def health() -> ScannerCapabilitiesResponse:
    from opensca_scanner import __version__

    return ScannerCapabilitiesResponse(version=__version__)


@router.get("/health", response_model=ScannerCapabilitiesResponse)
def health() -> ScannerCapabilitiesResponse:
    from opensca_scanner import __version__

    return ScannerCapabilitiesResponse(version=__version__)


@router.get("/capabilities", response_model=ScannerCapabilitiesResponse)
def capabilities() -> ScannerCapabilitiesResponse:
    from opensca_scanner import __version__

    return ScannerCapabilitiesResponse(version=__version__, engines=probe_engine_binaries())

@router.post("/tasks", response_model=ScannerTaskResponse)
def create_task(
    req: ScannerTaskCreateRequest,
    background_tasks: BackgroundTasks,
) -> ScannerTaskResponse:
    """创建扫描任务（仅内部调用方）。

    入参中的回调地址与工具/输入路径均来自外部，因此在受理阶段先做安全校验：
    回调地址必须为公网 http(s)，工具与输入路径必须位于服务端允许的根目录内。

    Raises:
        HTTPException: 400 —— 回调地址或路径不满足安全约束。
    """
    try:
        if req.callback_url:
            assert_safe_outbound_url(req.callback_url, purpose="扫描回调地址")
        validate_scan_request_paths(req)
    except UnsafeInputError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    task = _REGISTRY.create_task(req)
    background_tasks.add_task(_execute_task, task["scanner_task_id"])
    return ScannerTaskResponse(
        business_task_id=task["business_task_id"],
        scanner_task_id=task["scanner_task_id"],
        status=task["status"],
        message="任务已接收",
        queue_position=1,
    )


@router.get("/tasks/{scanner_task_id}", response_model=ScannerTaskStatusResponse)
def get_task(scanner_task_id: str) -> ScannerTaskStatusResponse:
    task = _REGISTRY.get_task(scanner_task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"任务不存在: {scanner_task_id}")
    return ScannerTaskStatusResponse(
        business_task_id=task["business_task_id"],
        scanner_task_id=task["scanner_task_id"],
        status=task["status"],
        progress=task.get("progress", 0),
        error=task.get("error", ""),
        result_object_key=task.get("result_object_key", ""),
        report_object_keys=task.get("report_object_keys", []),
        summary=task.get("summary", {}),
    )


@router.post("/tasks/{scanner_task_id}/cancel")
def cancel_task(scanner_task_id: str) -> dict[str, Any]:
    task = _REGISTRY.get_task(scanner_task_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"任务不存在: {scanner_task_id}")
    if task["status"] in {"completed", "failed", "cancelled"}:
        return {"status": task["status"], "message": "任务已结束"}
    _REGISTRY.update_task(scanner_task_id, status="cancelled", progress=100)
    return {"status": "cancelled", "scanner_task_id": scanner_task_id}
