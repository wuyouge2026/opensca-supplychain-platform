"""同步任务可靠性测试：防重入、任务历史、超时懒清理、Celery 投递路径。"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from rulehub.app import create_app
from rulehub.config import Settings

ADMIN = {"Authorization": "Bearer admin-token-1"}


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    """默认 mock 掉真实同步执行：任何 sync 触发仅走任务记录路径，
    严禁测试真实联网拉取大源（曾致临时目录写满 48GB 的事故根因）。"""
    monkeypatch.setenv("RULEHUB_TOKENS", "admin:admin-token-1,reader:r-token-1")
    s = Settings(data_dir=tmp_path / "data",
                 job_stale_seconds=1800)
    s.ensure_dirs()

    def fake_run_sync_job(channel: str, job_id: int, settings: Any, store: Any) -> None:
        store.finish_job(job_id, "done", "拉取 1 个文件(测试桩)")

    monkeypatch.setattr("rulehub.app.run_sync_job", fake_run_sync_job)
    return TestClient(create_app(s))


def test_sync_rejects_upload_channel(client: TestClient):
    r = client.post("/api/v1/channels/trivy-db/sync", headers=ADMIN)
    assert r.status_code == 400


def test_sync_reentry_returns_409(client: TestClient, monkeypatch):
    """已有运行中任务时再次触发同步返回 409（防重复拉取与发布竞争）。"""
    entered = False
    release = None

    def fake_run_sync_job(channel: str, job_id: int, settings: Any, store: Any) -> None:
        nonlocal entered, release
        import threading
        entered = True
        release = threading.Event()
        # 模拟长时间任务：挂住直到测试放行，结束后必须落任务终态
        release.wait(timeout=10)
        store.finish_job(job_id, "done", "released")

    monkeypatch.setattr("rulehub.app.run_sync_job", fake_run_sync_job)
    r1 = client.post("/api/v1/channels/osv/sync", headers=ADMIN)
    assert r1.status_code == 200, r1.text
    deadline = time.time() + 5
    while not entered and time.time() < deadline:
        time.sleep(0.05)
    assert entered

    r2 = client.post("/api/v1/channels/osv/sync", headers=ADMIN)
    assert r2.status_code == 409
    assert "已有同步任务在运行" in r2.json()["detail"]
    assert r2.json()["detail"].find(f"#{r1.json()['job_id']}") >= 0

    release.set()
    # 任务完成后可再次触发
    deadline = time.time() + 10
    while time.time() < deadline:
        jobs = client.get("/api/v1/jobs?channel=osv",
                          headers={"Authorization": "Bearer r-token-1"}).json()["jobs"]
        if jobs and jobs[0]["status"] != "running":
            break
        time.sleep(0.05)
    r3 = client.post("/api/v1/channels/osv/sync", headers=ADMIN)
    assert r3.status_code == 200


def test_job_history_listing(client: TestClient):
    r = client.post("/api/v1/channels/osv/sync", headers=ADMIN)
    job_id = r.json()["job_id"]
    jobs = client.get("/api/v1/jobs?channel=osv",
                      headers={"Authorization": "Bearer r-token-1"}).json()["jobs"]
    assert jobs[0]["id"] == job_id
    assert jobs[0]["channel"] == "osv"
    assert jobs[0]["job_type"] == "sync"


def test_stale_running_job_lazily_failed(tmp_path: Path, monkeypatch):
    """running 任务超过 stale_seconds 后，查询时被标记为 failed（懒清理）。"""
    monkeypatch.setenv("RULEHUB_TOKENS", "admin:admin-token-1,reader:r-token-1")
    s = Settings(data_dir=tmp_path / "data", job_stale_seconds=1)
    s.ensure_dirs()
    app = create_app(s)
    store = app.state.store
    job_id = store.create_job("platform", "sync")
    # 不启动真实执行，伪造一个"很久以前启动"的 running 任务
    import sqlite3
    with sqlite3.connect(s.db_path) as conn:
        conn.execute("UPDATE jobs SET started_at=datetime('now', '-2 hours') WHERE id=?",
                     (job_id,))
    client = TestClient(app)
    job = client.get(f"/api/v1/jobs/{job_id}",
                     headers={"Authorization": "Bearer r-token-1"}).json()["job"]
    assert job["status"] == "failed"
    assert "僵死" in job["detail"]
    # 懒清理后允许重新触发（running_job 不再返回旧任务）
    assert store.running_job("platform", stale_seconds=1) is None


def test_sync_dispatches_to_celery_when_broker_configured(tmp_path: Path, monkeypatch):
    """配置 RULEHUB_BROKER_URL 后任务投递 Celery 而非本地线程。"""
    monkeypatch.setenv("RULEHUB_TOKENS", "admin:admin-token-1")
    monkeypatch.setenv("RULEHUB_BROKER_URL", "redis://localhost:6399/9")
    sent: list[tuple] = []

    class FakeCelery:
        def send_task(self, name: str, args: list) -> None:
            sent.append((name, args))

    import rulehub.app as app_mod
    monkeypatch.setattr(app_mod, "_load_worker_app", lambda: FakeCelery())
    s = Settings(data_dir=tmp_path / "data")
    s.ensure_dirs()
    client = TestClient(create_app(s))
    r = client.post("/api/v1/channels/osv/sync", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["executor"] == "celery"
    assert sent == [("rulehub.sync_channel", ["osv", r.json()["job_id"]])]


def test_thread_executor_by_default(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RULEHUB_TOKENS", "admin:admin-token-1")
    monkeypatch.delenv("RULEHUB_BROKER_URL", raising=False)

    def fake_run_sync_job(channel: str, job_id: int, settings: Any, store: Any) -> None:
        store.finish_job(job_id, "done", "拉取 1 个文件")

    monkeypatch.setattr("rulehub.app.run_sync_job", fake_run_sync_job)
    s = Settings(data_dir=tmp_path / "data")
    s.ensure_dirs()
    client = TestClient(create_app(s))
    r = client.post("/api/v1/channels/platform/sync", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["executor"] == "thread"
