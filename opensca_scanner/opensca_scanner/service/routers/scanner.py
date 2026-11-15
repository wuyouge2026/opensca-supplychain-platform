"""Internal scanner API for orchestrating Dockerized scan workers."""

from __future__ import annotations

import logging
import os
import threading
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from opensca_scanner.core.scan_guard import (
    UnsafeInputError,
    assert_safe_outbound_url,
    validate_scan_request_paths,
)
from opensca_scanner.service import scan_status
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

    def progress_cb(percent: int, message: str) -> None:
        """阶段进度落地：写任务注册表（spring 轮询/回调可见）并异步上报，不阻塞扫描。"""
        updated = _REGISTRY.update_task(
            scanner_task_id, progress=int(percent), stage_message=str(message))
        threading.Thread(
            target=_notify_callback, args=(req, scanner_task_id, dict(updated)),
            daemon=True, name=f"scan-progress-{scanner_task_id}",
        ).start()

    try:
        _REGISTRY.update_task(
            scanner_task_id, status="running", progress=10,
            stage_message="任务已受理，正在准备扫描环境…")
        # 开局 RUNNING 心跳（D5/D1）：任务一受理就先回调一次，让平台侧立刻看到
        # "已开始"而不是停在 QUEUED 等终态回调——扫描可能很久，没有心跳时
        # 平台/看板只能靠超时判活，用户看到的是"卡住"。
        _notify_callback(req, scanner_task_id, dict(_REGISTRY.tasks[scanner_task_id]))
        result: ScannerTaskResult = _REGISTRY.runtime.run_task(req, progress_callback=progress_cb)
        _REGISTRY.update_task(
            scanner_task_id,
            status=result.status,
            progress=100,
            summary=result.summary,
            result_object_key=result.result_object_key,
            report_object_keys=result.report_object_keys,
            error=result.error,
            stage_message="扫描完成",
        )
        _notify_callback(req, scanner_task_id, _REGISTRY.tasks[scanner_task_id])
    except Exception as exc:
        logger.exception("Scanner task failed: %s", scanner_task_id)
        _REGISTRY.update_task(
            scanner_task_id,
            status="failed",
            progress=100,
            error=str(exc),
            stage_message=f"扫描失败：{exc}",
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
        "progress": int(task.get("progress", 0)),
        "stageMessage": task.get("stage_message", ""),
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


@router.get("/health", response_model=ScannerCapabilitiesResponse)
def health() -> ScannerCapabilitiesResponse:
    from opensca_scanner import __version__

    return ScannerCapabilitiesResponse(version=__version__)


@router.get("/capabilities", response_model=ScannerCapabilitiesResponse)
def capabilities() -> ScannerCapabilitiesResponse:
    from opensca_scanner import __version__

    return ScannerCapabilitiesResponse(version=__version__)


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
        stage_message=task.get("stage_message", ""),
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
    # 终态判定统一走 scan_status（问题清单第 7 项）：两条链路此前各写一份状态集合。
    # 注意：对 Java 的线上状态字（queued/running/...）保持不变——Java 侧按 "queued"
    # 识别排队态，改成 pending 会落到它不认识的分支。
    if scan_status.is_terminal(task.get("status")):
        return {"status": task.get("status", ""), "message": "任务已结束"}
    _REGISTRY.update_task(scanner_task_id, status=scan_status.CANCELLED, stage="cancelled")
    return {"status": scan_status.CANCELLED, "scanner_task_id": scanner_task_id}
