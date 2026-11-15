"""扫描链路状态/进度口径统一测试（对应问题清单第 7 项）。

历史缺陷：同一个扫描引擎有两条入口——``/api/scan``（线程队列）与
``/api/internal/scanner``（注册表 + Runtime）。两者状态字与进度字段各说各话：
主链路用 pending/running/completed 但**没有进度**，内部链路用 queued 且有
progress 0-100 / stage_message。结果同一个扫描在两处看到的"进行到哪了"不一致。

修复后锁住：
1. 状态归一函数能吃掉历史别名（queued/created/success…），终态判定只有一套；
2. 主链路补齐 progress/stage，且与内部链路同一契约（0 起、100 完）；
3. 取消语义不因归一化而放宽——终态任务仍不可取消。
"""

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from opensca_scanner.core.models import Report
from opensca_scanner.service import fastapi_app, scan_status
from opensca_scanner.service.db import FileStorage
from opensca_scanner.service.schemas import ScanRequest


class TestStatusVocabulary:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("queued", "pending"),
            ("created", "pending"),
            ("accepted", "pending"),
            ("RUNNING", "running"),
            ("completed", "completed"),
            ("success", "completed"),
            ("failed", "failed"),
            ("error", "failed"),
            ("cancelled", "cancelled"),
            ("canceled", "cancelled"),
        ],
    )
    def test_aliases_normalized(self, raw, expected):
        assert scan_status.normalize(raw) == expected

    def test_unknown_status_not_invented(self):
        """不认识的状态原样返回，不臆造成 pending（否则会掩盖异常）。"""
        assert scan_status.normalize("weird-state") == "weird-state"

    def test_empty_status(self):
        assert scan_status.normalize(None) == ""
        assert scan_status.normalize("  ") == ""

    @pytest.mark.parametrize("status", ["completed", "failed", "cancelled", "CANCELED"])
    def test_terminal(self, status):
        assert scan_status.is_terminal(status) is True

    @pytest.mark.parametrize("status", ["pending", "queued", "running", None])
    def test_not_terminal(self, status):
        assert scan_status.is_terminal(status) is False

    def test_helpers(self):
        assert scan_status.is_pending("queued") is True
        assert scan_status.is_running("RUNNING") is True


class _ProgressEngine:
    """模拟引擎按阶段上报进度，然后正常返回。"""

    observed: list[tuple[int, str]] = []

    def __init__(self, **kwargs):
        pass

    def run(self, project_path, formats, output_dir, progress_callback=None):
        for pct, msg in ((15, "解析依赖"), (50, "执行引擎"), (88, "计算评分")):
            self.observed.append((pct, msg))
            if progress_callback:
                progress_callback(pct, msg)
        # 重复上报应被节流（不会写库多次）
        if progress_callback:
            progress_callback(88, "计算评分")
        return Report(project_name="demo", scan_time=datetime.now())


@pytest.fixture()
def storage(tmp_path, monkeypatch):
    fastapi_app._storage = FileStorage(str(tmp_path / "scan_results.json"))
    monkeypatch.setattr(fastapi_app, "ScanEngine", _ProgressEngine)
    _ProgressEngine.observed = []
    return fastapi_app._storage


@pytest.fixture()
def project_dir(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "pom.xml").write_text("<project/>", encoding="utf-8")
    return d


class TestMainPipelineProgress:
    def test_progress_is_persisted_and_completed_at_100(
        self, storage, project_dir, tmp_path
    ):
        scan_id = "scan-progress-1"
        storage.update(scan_id, {"status": "pending", "project_path": str(project_dir)})
        req = ScanRequest(
            project_path=str(project_dir),
            formats=["json"],
            output_dir=str(tmp_path / "out"),
            project_name="demo",
        )

        fastapi_app._run_scan_task(scan_id, req)

        record = storage.get(scan_id)
        assert record["status"] == "completed"
        # 终态进度必须补到 100，与内部链路一致
        assert record["progress"] == 100
        assert record["stage"] == "completed"
        # 阶段确实被引擎回调驱动过
        assert _ProgressEngine.observed

    def test_cancelled_task_does_not_jump_to_100(self, storage, project_dir, tmp_path):
        """取消不是"完成"，进度不得被刷成 100。"""

        class _CancelEngine(_ProgressEngine):
            def run(self, project_path, formats, output_dir, progress_callback=None):
                if progress_callback:
                    progress_callback(40, "执行引擎")
                fastapi_app._storage.update(
                    "scan-progress-2", {"status": "cancelled", "cancelled_at": "mid"}
                )
                return Report(project_name="demo", scan_time=datetime.now())

        fastapi_app.ScanEngine = _CancelEngine  # monkeypatch 由 fixture 管理对象，这里直接换类
        scan_id = "scan-progress-2"
        storage.update(scan_id, {"status": "pending", "project_path": str(project_dir)})
        req = ScanRequest(
            project_path=str(project_dir),
            formats=["json"],
            output_dir=str(tmp_path / "out"),
            project_name="demo",
        )

        fastapi_app._run_scan_task(scan_id, req)

        record = storage.get(scan_id)
        assert record["status"] == "cancelled"
        assert record.get("progress") != 100, "取消不得伪装成完成"


class TestCancelRespectsTerminal:
    def test_queued_task_can_be_cancelled(self, storage):
        """queued 是别名，不是终态，必须允许取消。"""
        storage.update("scan-q", {"status": "queued", "project_path": "/tmp/x"})
        client = TestClient(fastapi_app.app)

        resp = client.post("/api/scan/scan-q/cancel")

        assert resp.status_code == 200
        assert resp.json()["status"] == "cancelled"
        assert storage.get("scan-q")["status"] == "cancelled"

    def test_completed_task_cannot_be_cancelled(self, storage):
        storage.update("scan-done", {"status": "completed", "project_path": "/tmp/x"})
        client = TestClient(fastapi_app.app)

        resp = client.post("/api/scan/scan-done/cancel")

        assert resp.status_code == 200
        assert resp.json()["status"] == "completed"
        assert "已结束" in resp.json()["message"]
