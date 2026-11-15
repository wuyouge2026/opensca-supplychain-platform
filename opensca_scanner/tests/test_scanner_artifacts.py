"""Tests for scanner artifact helpers and internal task API."""

from __future__ import annotations

from fastapi.testclient import TestClient

from opensca_scanner.service import fastapi_app
from opensca_scanner.service.artifacts import LocalArtifactStore
from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
from opensca_scanner.service.scanner_runtime import ScannerRuntime, ScannerTaskResult


def test_local_artifact_store_roundtrip(tmp_path):
    store = LocalArtifactStore(tmp_path / "artifacts")
    source = tmp_path / "input.txt"
    source.write_text("hello", encoding="utf-8")

    uploaded = store.upload_file(source, "uploads/demo/input.txt", content_type="text/plain")
    assert uploaded.key == "uploads/demo/input.txt"
    downloaded = store.download_file("uploads/demo/input.txt", tmp_path / "copy.txt")
    assert downloaded.read_text(encoding="utf-8") == "hello"


def test_internal_scanner_capabilities_endpoint(monkeypatch):
    # 内部接口已改为 fail-closed：必须配置服务间凭据并随请求携带
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "test-internal-token")
    client = TestClient(fastapi_app.app)
    response = client.get(
        "/api/internal/scanner/capabilities",
        headers={"X-Internal-Token": "test-internal-token"},
    )
    assert response.status_code == 200
    assert response.json()["name"] == "opensca-scanner"


def test_internal_scanner_capabilities_endpoint_requires_token():
    client = TestClient(fastapi_app.app)
    # 未携带凭据时必须被拒绝（未配置凭据为 503，配置后凭据错误为 401）
    assert client.get("/api/internal/scanner/capabilities").status_code in (401, 503)


def test_internal_scanner_task_lifecycle(monkeypatch):
    from opensca_scanner.service.routers import scanner as scanner_router

    def fake_run_task(req, progress_callback=None):  # noqa: ARG001 - 契约含进度回调
        return ScannerTaskResult(
            status="completed",
            summary={"overall_score": 91, "total_findings": 3},
            result_object_key="results/task_001/result.json",
            report_object_keys=["results/task_001/report.json"],
        )

    monkeypatch.setattr(scanner_router._REGISTRY.runtime, "run_task", fake_run_task)
    # 内部接口已改为 fail-closed：必须配置服务间凭据并随请求携带
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "test-internal-token")
    headers = {"X-Internal-Token": "test-internal-token"}
    client = TestClient(fastapi_app.app)
    response = client.post(
        "/api/internal/scanner/tasks",
        headers=headers,
        json={
            "business_task_id": "task_001",
            "input_object_key": "uploads/task_001/source.zip",
            "output_prefix": "results/task_001",
            "formats": ["json"],
        },
    )
    assert response.status_code == 200
    task_id = response.json()["scanner_task_id"]

    status = client.get(f"/api/internal/scanner/tasks/{task_id}", headers=headers)
    assert status.status_code == 200
    body = status.json()
    assert body["status"] == "completed"
    assert body["summary"]["overall_score"] == 91


def test_internal_scanner_task_posts_callback(monkeypatch):
    from opensca_scanner.service.routers import scanner as scanner_router

    callbacks = []

    class FakeResponse:
        def raise_for_status(self):
            return None

    class FakeClient:
        def __init__(self, timeout):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return None

        def post(self, url, json, **kwargs):
            callbacks.append((url, json, kwargs.get("headers", {})))
            return FakeResponse()

    def fake_run_task(req, progress_callback=None):  # noqa: ARG001 - 契约含进度回调
        return ScannerTaskResult(
            status="completed",
            summary={"overall_score": 88},
            result_object_key="results/task_cb/result.json",
            report_object_keys=["results/task_cb/report.json"],
        )

    monkeypatch.setattr(scanner_router._REGISTRY.runtime, "run_task", fake_run_task)
    monkeypatch.setattr("httpx.Client", FakeClient)
    # 内部接口已改为 fail-closed：必须配置服务间凭据并随请求携带
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "test-internal-token")
    # 服务间回调地址属于受信内网目标，需显式加入出站白名单
    monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "spring-api")

    client = TestClient(fastapi_app.app)
    response = client.post(
        "/api/internal/scanner/tasks",
        headers={"X-Internal-Token": "test-internal-token"},
        json={
            "business_task_id": "task_cb",
            "input_object_key": "uploads/task_cb/source.zip",
            "output_prefix": "results/task_cb",
            "formats": ["json"],
            "callback_url": "http://spring-api:8080/api/internal/scanner/callback",
        },
    )

    assert response.status_code == 200
    # 行为契约（缺陷 D5/D1 修复后）：任务开始时立即上报一次 RUNNING 心跳，终态再上报一次；
    # 两次都必须携带服务间凭据。
    assert callbacks[0][0] == "http://spring-api:8080/api/internal/scanner/callback"
    assert callbacks[0][1]["businessTaskId"] == "task_cb"
    assert callbacks[0][1]["status"] == "running"
    assert callbacks[0][1]["progress"] == 10

    final = callbacks[-1][1]
    assert final["businessTaskId"] == "task_cb"
    assert final["status"] == "completed"
    assert final["progress"] == 100
    # 回调必须携带服务间凭据（后端内部接口已改为 fail-closed）
    for callback_url, _, headers in callbacks:
        assert callback_url == "http://spring-api:8080/api/internal/scanner/callback"
        assert headers.get("X-Internal-Token") == "test-internal-token"


def test_scanner_task_request_schema_accepts_object_storage_fields():
    req = ScannerTaskCreateRequest(
        business_task_id="task_001",
        input_object_key="uploads/task_001/source.zip",
        output_prefix="results/task_001",
        formats=["json", "html"],
        callback_url="http://spring-api/api/internal/scanner/callback",
    )
    assert req.input_object_key.endswith("source.zip")
    assert req.output_prefix == "results/task_001"


def test_scanner_runtime_handles_invalid_input_object(tmp_path, monkeypatch):
    store = LocalArtifactStore(tmp_path / "artifacts")
    runtime = ScannerRuntime(store)
    req = ScannerTaskCreateRequest(
        business_task_id="task_404",
        input_object_key="uploads/missing.zip",
        output_prefix="results/task_404",
    )
    try:
        runtime.run_task(req)
        raised = False
    except FileNotFoundError:
        raised = True
    assert raised is True
