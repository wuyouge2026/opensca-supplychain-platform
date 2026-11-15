"""扫描任务取消语义回归测试（对应问题清单第 3 项）。

历史缺陷：`/scan/{id}/cancel` 只把状态置 `cancelled`，而 worker 结束时无条件写
`completed`，于是"运行中取消"实际无效——用户在界面上点了取消，几分钟后任务又
自己变成"已完成"。本文件锁住三条不变式：

1. 运行中收到取消 → 结束时状态仍是 `cancelled`，且已产出结果不丢（附标记）；
2. 未取消的正常任务 → 仍然 `completed`（别把修复做成"永不完成"）；
3. 取消后的失败 → 保持 `cancelled`，不被 `failed` 二次覆盖。
"""

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from opensca_scanner.core.models import Report
from opensca_scanner.service import fastapi_app
from opensca_scanner.service.db import FileStorage
from opensca_scanner.service.schemas import ScanRequest


def _minimal_report() -> Report:
    """最小可用报告：足以走通证据持久化与结果摘要。"""
    return Report(project_name="demo", scan_time=datetime.now())


class _StubEngine:
    """替代 ScanEngine：run() 期间按需把任务状态改成 cancelled。"""

    cancel_during_run = False
    raise_during_run = False

    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def run(self, project_path, formats, output_dir, progress_callback=None):
        if progress_callback:
            progress_callback(10, "starting")
        if self.cancel_during_run:
            # 精确模拟"扫描执行中用户点了取消"
            fastapi_app._storage.update(
                _StubEngine.scan_id, {"status": "cancelled", "cancelled_at": "mid-run"}
            )
        if self.raise_during_run:
            raise RuntimeError("模拟扫描失败")
        return _minimal_report()


@pytest.fixture()
def storage(tmp_path, monkeypatch):
    fastapi_app._storage = FileStorage(str(tmp_path / "scan_results.json"))
    monkeypatch.setattr(fastapi_app, "ScanEngine", _StubEngine)
    return fastapi_app._storage


@pytest.fixture()
def project_dir(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "pom.xml").write_text("<project/>", encoding="utf-8")
    return d


def _request(project_dir, tmp_path) -> ScanRequest:
    return ScanRequest(
        project_path=str(project_dir),
        formats=["json"],
        output_dir=str(tmp_path / "out"),
        project_name="demo",
    )


class TestCancelDuringRun:
    def test_cancelled_status_survives_completion(self, storage, project_dir, tmp_path):
        """运行中取消后，worker 结束不得把 cancelled 覆盖成 completed。"""
        scan_id = "scan-cancel-1"
        storage.update(scan_id, {"status": "running", "project_path": str(project_dir)})
        _StubEngine.scan_id = scan_id
        _StubEngine.cancel_during_run = True
        _StubEngine.raise_during_run = False
        try:
            fastapi_app._run_scan_task(scan_id, _request(project_dir, tmp_path))
        finally:
            _StubEngine.cancel_during_run = False

        record = storage.get(scan_id)
        assert record["status"] == "cancelled", "取消被 worker 的 completed 覆盖"
        assert record.get("cancelled_during_run") is True
        # 已产出的结果不能因为取消而丢失
        assert record.get("overall_score") is not None
        assert record.get("report_paths") is not None

    def test_normal_completion_still_completed(self, storage, project_dir, tmp_path):
        """未取消的任务必须正常变成 completed。"""
        scan_id = "scan-normal-1"
        storage.update(scan_id, {"status": "running", "project_path": str(project_dir)})
        _StubEngine.scan_id = scan_id
        _StubEngine.cancel_during_run = False
        _StubEngine.raise_during_run = False

        fastapi_app._run_scan_task(scan_id, _request(project_dir, tmp_path))

        record = storage.get(scan_id)
        assert record["status"] == "completed"
        assert "cancelled_during_run" not in record

    def test_failure_after_cancel_keeps_cancelled(self, storage, project_dir, tmp_path):
        """取消后即使扫描报错，也保持 cancelled 而非 failed。"""
        scan_id = "scan-cancel-2"
        storage.update(scan_id, {"status": "running", "project_path": str(project_dir)})
        _StubEngine.scan_id = scan_id
        _StubEngine.cancel_during_run = True
        _StubEngine.raise_during_run = True
        try:
            fastapi_app._run_scan_task(scan_id, _request(project_dir, tmp_path))
        finally:
            _StubEngine.cancel_during_run = False
            _StubEngine.raise_during_run = False

        record = storage.get(scan_id)
        assert record["status"] == "cancelled"
        assert "模拟扫描失败" in record.get("error", "")


class TestCancelEndpointSemantics:
    def test_cancel_queued_task_reports_queued_scope(self, storage):
        scan_id = "scan-queued-1"
        storage.update(scan_id, {"status": "pending", "project_path": "/tmp/x"})
        client = TestClient(fastapi_app.app)

        resp = client.post(f"/api/scan/{scan_id}/cancel")

        assert resp.status_code == 200
        assert resp.json()["scope"] == "queued"
        assert storage.get(scan_id)["status"] == "cancelled"

    def test_cancel_running_task_reports_running_scope(self, storage):
        scan_id = "scan-running-1"
        storage.update(scan_id, {"status": "running", "project_path": "/tmp/x"})
        client = TestClient(fastapi_app.app)

        resp = client.post(f"/api/scan/{scan_id}/cancel")

        assert resp.status_code == 200
        body = resp.json()
        assert body["scope"] == "running"
        assert "保留" in body["message"]
        # 不再把 completed_at 提前写上（取消 ≠ 完成）
        assert "completed_at" not in storage.get(scan_id)
