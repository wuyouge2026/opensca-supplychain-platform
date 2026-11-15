"""rulehub_client 端到端测试：起真实服务（随机端口），验证
检查/下载/校验/原子应用/增量更新完整链路。"""

from __future__ import annotations

import io
import socket
import tarfile
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from rulehub.app import create_app
from rulehub.config import Settings
from rulehub_client.updater import HubClient, Updater

TOKEN = "e2e-reader-token"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _make_tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture()
def hub(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RULEHUB_TOKENS", f"admin:admin-token-1,reader:{TOKEN}")
    settings = Settings(data_dir=tmp_path / "hub-data")
    settings.ensure_dirs()
    app = create_app(settings)
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    # 等待服务就绪
    hub_client = HubClient(base, TOKEN)
    for _ in range(50):
        try:
            hub_client.health()
            break
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    else:
        raise RuntimeError("测试服务未就绪")
    yield hub_client
    server.should_exit = True
    thread.join(timeout=5)


def _publish(hub: HubClient, files: dict[str, bytes], channel: str = "platform",
             notes: str = "") -> str:
    import urllib.request
    boundary = "----rulehubtest"
    payload = _make_tar(files)
    body = (f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="pkg.tar.gz"\r\n'
            f"Content-Type: application/gzip\r\n\r\n").encode() + payload + \
        f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        f"{hub.hub_url}/api/v1/channels/{channel}/upload",
        data=body, method="POST",
        headers={"Authorization": f"Bearer admin-token-1",
                 "Content-Type": f"multipart/form-data; boundary={boundary}"})
    import json as _json
    with urllib.request.urlopen(req, timeout=60) as resp:
        return _json.loads(resp.read())["version"]


def test_end_to_end_update_flow(tmp_path: Path, hub: HubClient):
    libpack = tmp_path / "libpack"
    updater = Updater(hub, libpack)

    # v1 发布
    _publish(hub, {"cn_vuln_db.json": b'{"items":[1]}',
                   "license_db.json": b'{"licenses":[]}'})
    results = updater.update(["platform"])
    assert results[0]["action"] == "updated"
    assert (libpack / "platform" / "cn_vuln_db.json").read_bytes() == b'{"items":[1]}'

    # 再跑一次：应 up-to-date
    results = updater.update(["platform"])
    assert results[0]["action"] == "up-to-date"

    # v2 发布：修改 + 删除 + 新增
    v2 = _publish(hub, {"cn_vuln_db.json": b'{"items":[2]}',
                        "kev.json": b'{"vulnerabilities":[]}'})
    results = updater.update(["platform"])
    assert results[0]["action"] == "updated"
    assert results[0]["version"] == v2
    target = libpack / "platform"
    assert (target / "cn_vuln_db.json").read_bytes() == b'{"items":[2]}'
    assert (target / "kev.json").is_file()
    assert not (target / "license_db.json").exists()  # 增量删除生效

    # 本地状态记录
    state = updater.applied_versions()
    assert state["platform"] == v2


def test_custom_channel_goes_to_channels_dir(tmp_path: Path, hub: HubClient):
    updater = Updater(hub, tmp_path / "libpack")
    _publish(hub, {"rule.yaml": b"id: demo"}, channel="jelly-templates",
             notes="自定义通道")
    results = updater.update(["jelly-templates"])
    assert results[0]["action"] == "updated"
    assert (tmp_path / "libpack" / "channels" / "jelly-templates" / "rule.yaml").is_file()


def test_corrupted_package_detected(tmp_path: Path, hub: HubClient, monkeypatch):
    updater = Updater(hub, tmp_path / "libpack")
    _publish(hub, {"a.json": b"{}"})
    # 篡改下载内容，模拟传输损坏 → sha256/manifest 校验必须失败（流式下载路径）
    def _corrupted_download_to_file(channel, version, kind, dest, since=""):
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"corrupted-bytes")
        return dest
    monkeypatch.setattr(hub, "download_to_file", _corrupted_download_to_file)
    results = updater.update(["platform"])
    assert results[0]["action"] == "failed"
    # 失败后 libpack 不应留下半成品
    assert not (tmp_path / "libpack" / "platform").exists()


def test_partial_channel_failure_isolated(tmp_path: Path, hub: HubClient):
    """一个通道失败不影响其余通道（批量更新隔离性）。"""
    updater = Updater(hub, tmp_path / "libpack")
    _publish(hub, {"ok.json": b"1"}, channel="platform")
    results = updater.update(["platform", "no-such-channel"])
    actions = {r["channel"]: r["action"] for r in results}
    assert actions["platform"] == "updated"
    assert actions["no-such-channel"] == "failed"
