"""API 集成测试：通道管理、上传发布、清单/包/下载、认证、管理页。"""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rulehub.app import create_app
from rulehub.config import Settings

ADMIN = {"Authorization": "Bearer admin-token-1"}
READER = {"Authorization": "Bearer scanner-token-1"}


def make_settings(tmp_path: Path) -> Settings:
    s = Settings(data_dir=tmp_path / "data")
    s.ensure_dirs()
    return s


@pytest.fixture()
def client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("RULEHUB_TOKENS", "admin:admin-token-1,scanner:scanner-token-1")
    app = create_app(make_settings(tmp_path))
    return TestClient(app)


def test_health_no_auth(client: TestClient):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["service"] == "rulehub"


def test_default_channels_seeded(client: TestClient):
    r = client.get("/api/v1/channels", headers=READER)
    assert r.status_code == 200
    names = [c["name"] for c in r.json()["channels"]]
    assert {"platform", "trivy-db", "osv", "semgrep-rules"} <= set(names)


def test_auth_required(client: TestClient):
    assert client.get("/api/v1/channels").status_code == 401
    assert client.get("/api/v1/channels",
                      headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_reader_cannot_publish(client: TestClient):
    r = client.post("/api/v1/channels/platform/sync", headers=READER)
    assert r.status_code == 403


def _make_rules_tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_upload_publish_and_download_full(client: TestClient):
    pkg = _make_rules_tar({"platform/malicious_packages.json": b'{"packages":[]}',
                           "platform/kev.json": b'{"vulnerabilities":[]}'})
    r = client.post("/api/v1/channels/platform/upload?notes=smoke", headers=ADMIN,
                    files={"file": ("rules.tar.gz", pkg, "application/gzip")})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["created"] is True
    version = body["version"]

    latest = client.get("/api/v1/channels/platform/latest", headers=READER).json()
    assert latest["version"] == version

    m = client.get("/api/v1/channels/platform/manifest", headers=READER).json()
    paths = {f["path"] for f in m["manifest"]["files"]}
    assert paths == {"platform/malicious_packages.json", "platform/kev.json"}

    pkgs = client.get("/api/v1/channels/platform/packages", headers=READER).json()
    assert len(pkgs["packages"]) == 1
    assert pkgs["packages"][0]["kind"] == "full"

    dl = client.get("/api/v1/channels/platform/download?kind=full", headers=READER)
    assert dl.status_code == 200
    assert dl.headers["X-Package-Sha256"] == pkgs["packages"][0]["sha256"]

    # 幂等：同一内容再上传不产生新版本
    r2 = client.post("/api/v1/channels/platform/upload", headers=ADMIN,
                     files={"file": ("rules.tar.gz", pkg, "application/gzip")})
    assert r2.json()["created"] is False


def test_upload_rejects_path_traversal(client: TestClient):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="../evil.txt")
        info.size = 3
        tar.addfile(info, io.BytesIO(b"bad"))
    r = client.post("/api/v1/channels/platform/upload", headers=ADMIN,
                    files={"file": ("evil.tar.gz", buf.getvalue(), "application/gzip")})
    assert r.status_code == 400


def test_incremental_package_flow(client: TestClient, tmp_path: Path):
    # v1
    pkg1 = _make_rules_tar({"a.json": b"{}"})
    v1 = client.post("/api/v1/channels/osv/upload", headers=ADMIN,
                     files={"file": ("v1.tar.gz", pkg1, "application/gzip")}).json()
    # v2：修改 a.json、新增 b.json
    pkg2 = _make_rules_tar({"a.json": b'{"x":1}', "b.json": b"new"})
    v2 = client.post("/api/v1/channels/osv/upload", headers=ADMIN,
                     files={"file": ("v2.tar.gz", pkg2, "application/gzip")}).json()
    assert v1["version"] != v2["version"]

    pkgs = client.get(
        f"/api/v1/channels/osv/packages?version={v2['version']}"
        f"&kind=incremental&since={v1['version']}", headers=READER).json()
    assert len(pkgs["packages"]) == 1
    incr = pkgs["packages"][0]
    assert incr["base_version"] == v1["version"]

    dl = client.get(
        f"/api/v1/channels/osv/download?version={v2['version']}"
        f"&kind=incremental&since={v1['version']}", headers=READER)
    assert dl.status_code == 200
    m = json.loads(_read_manifest_from_bytes(dl.content))
    assert {f["path"] for f in m["files"]} == {"a.json", "b.json"}


def _read_manifest_from_bytes(payload: bytes) -> bytes:
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
        return tar.extractfile("manifest.json").read()


def test_channel_name_validation(client: TestClient):
    r = client.post("/api/v1/channels", headers=ADMIN,
                    json={"name": "../evil", "kind": "upload"})
    assert r.status_code == 400
    r = client.post("/api/v1/channels", headers=ADMIN,
                    json={"name": "bad name", "kind": "upload"})
    assert r.status_code == 400


def test_sync_channel_requires_sync_kind(client: TestClient):
    r = client.post("/api/v1/channels/trivy-db/sync", headers=ADMIN)
    assert r.status_code == 400


def test_admin_page_served(client: TestClient):
    r = client.get("/admin")
    assert r.status_code == 200
    assert "RuleHub" in r.text


def test_404_for_unknown_channel(client: TestClient):
    assert client.get("/api/v1/channels/no-such/latest",
                      headers=READER).status_code == 404
