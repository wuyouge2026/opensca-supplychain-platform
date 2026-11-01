"""G-20 Python SDK 单元测试（urllib 全量 mock，不依赖运行中的平台）。"""

import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from opensca_client import OpenScaClient, OpenScaError  # noqa: E402


class FakeResponse(io.BytesIO):
    def __init__(self, status, body):
        super().__init__(body)
        self.status = status


def _patch_urlopen(monkeypatch, routes):
    """routes: [(method, path_suffix, status, body_dict_or_bytes)]。"""
    calls = []

    def fake_urlopen(req, timeout=None):
        calls.append((req.get_method(), req.full_url, dict(req.header_items())))
        for method, suffix, status, body in routes:
            if req.get_method() == method and req.full_url.endswith(suffix):
                payload = body if isinstance(body, bytes) else json.dumps(body).encode()
                return FakeResponse(status, payload)
        raise AssertionError(f"unexpected request: {req.get_method()} {req.full_url}")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    return calls


@pytest.fixture
def client(monkeypatch):
    c = OpenScaClient("http://plat.example.com", "ci", "secret")
    _patch_urlopen(monkeypatch, [
        ("POST", "/api/auth/login", 200, {"token": "tok-1", "user": {"username": "ci"}}),
    ])
    c.login()
    return c


class TestLogin:
    def test_success_sets_token(self, client):
        assert client.token == "tok-1"

    def test_bad_credentials_raise(self, monkeypatch):
        _patch_urlopen(monkeypatch, [("POST", "/api/auth/login", 401, {"message": "bad"})])
        with pytest.raises(OpenScaError):
            OpenScaClient("http://plat", "u", "p").login()


class TestScanFlow:
    def test_create_scan_uploads_multipart(self, client, monkeypatch, tmp_path):
        f = tmp_path / "app.zip"
        f.write_bytes(b"PK\x03\x04")
        calls = _patch_urlopen(monkeypatch, [
            ("POST", "/api/scans", 200, {"id": 9, "status": "QUEUED"}),
        ])
        out = client.create_scan(file_path=str(f), project_name="p1",
                                 extra={"scanScope": "direct_only"})
        assert out["task"]["id"] == 9
        method, url, headers = calls[-1]
        assert method == "POST" and url.endswith("/api/scans")
        assert headers.get("Authorization") == "Bearer tok-1"

    def test_wait_scan_returns_on_terminal(self, client, monkeypatch):
        routes = [("GET", "/api/scans/9", 200, {"id": 9, "status": "RUNNING"})]
        _patch_urlopen(monkeypatch, routes)
        # 第二次查询直接返回 COMPLETED
        def fake_urlopen(req, timeout=None):
            body = json.dumps({"id": 9, "status": "COMPLETED"}).encode()
            return FakeResponse(200, body)
        monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
        out = client.wait_scan(9, poll_s=0)
        assert out["task"]["status"] == "COMPLETED"

    def test_verdict_extracted(self, client, monkeypatch):
        doc = {"id": 9, "status": "COMPLETED",
               "summary": {"verdict": {"level": "block", "reason": "critical>0"}}}
        monkeypatch.setattr(
            "urllib.request.urlopen",
            lambda req, timeout=None: FakeResponse(200, json.dumps(doc).encode()))
        v = client.verdict(9)
        assert v["level"] == "block"


class TestReports:
    def test_list_and_download(self, client, monkeypatch, tmp_path):
        calls = _patch_urlopen(monkeypatch, [
            ("GET", "/api/reports?scanTaskId=9", 200, [{"id": 30, "format": "json"}]),
            ("GET", "/api/reports/30/download", 200, b"report-bytes"),
        ])
        assert client.reports(9)[0]["id"] == 30
        out = client.download_report(30, str(tmp_path / "r.json"))
        assert (Path(out).read_bytes() == b"report-bytes")

    def test_download_http_error(self, client, monkeypatch, tmp_path):
        _patch_urlopen(monkeypatch, [
            ("GET", "/api/reports/404/download", 404, {"message": "no"}),
        ])
        with pytest.raises(OpenScaError):
            client.download_report(404, str(tmp_path / "x"))
