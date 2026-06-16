"""Internal scanner API for orchestrating Dockerized scan workers."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException

from opensca_scanner.service.scanner_models import (
    ScannerCapabilitiesResponse,
    ScannerTaskCreateRequest,
    ScannerTaskResponse,
    ScannerTaskStatusResponse,
)
from opensca_scanner.service.scanner_runtime import ScannerRuntime, ScannerTaskResult

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal/scanner", tags=["scanner"])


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
    try:
        _REGISTRY.update_task(scanner_task_id, status="running", progress=10)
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
        _notify_callback(req, scanner_task_id, _REGISTRY.tasks[scanner_task_id])
    except Exception as exc:
        logger.exception("Scanner task failed: %s", scanner_task_id)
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
        "summary": task.get("summary", {}),
        "resultObjectKey": task.get("result_object_key", ""),
        "reportObjectKeys": task.get("report_object_keys", []),
        "error": task.get("error", ""),
    }
    try:
        import httpx

        with httpx.Client(timeout=10.0) as client:
            response = client.post(req.callback_url, json=payload)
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
