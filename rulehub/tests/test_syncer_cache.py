"""syncer 同步优化测试：条件缓存（304/降级）、流式下载、临时文件清理、EPSS Top N。"""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from rulehub import syncer
from rulehub.syncer import (SyncError, _fetch_github_tarball, _fetch_malicious,
                             download_file, http_get, run_sync)


class FakeResponse:
    """模拟 urlopen 响应：必须实现 EOF 语义（read 耗尽后返回 b''），
    否则 copyfileobj 会无限写入（曾致磁盘写满的事故根因）。"""

    def __init__(self, status: int = 200, body: bytes = b"",
                 headers: dict | None = None):
        self.status = status
        self.code = status
        self._body = io.BytesIO(body)
        self.headers = headers or {}

    def read(self, *a) -> bytes:
        return self._body.read(*a)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self._body.close()
        return False


@pytest.fixture()
def cache_dir(tmp_path: Path) -> Path:
    d = tmp_path / "http-cache"
    d.mkdir()
    return d


def test_http_get_caches_body_and_validators(cache_dir: Path, monkeypatch):
    url = "https://example.test/data.json"
    monkeypatch.setattr(syncer, "_open_url",
                        lambda u, h, t: FakeResponse(200, b'{"v":1}',
                                                     {"ETag": '"abc123"'}))
    assert http_get(url, cache_dir=cache_dir) == b'{"v":1}'
    # 第二次：服务端 304 → 直接返回缓存体
    def not_modified(u, h, t):
        assert h.get("If-None-Match") == '"abc123"'
        raise syncer.urllib.error.HTTPError(url, 304, "Not Modified", {}, io.BytesIO())
    monkeypatch.setattr(syncer, "_open_url", not_modified)
    assert http_get(url, cache_dir=cache_dir) == b'{"v":1}'


def test_http_get_falls_back_to_cache_on_network_failure(cache_dir: Path, monkeypatch):
    """网络抖动且重试耗尽时降级使用缓存旧数据（可用性优先）。"""
    url = "https://example.test/kev.json"
    monkeypatch.setattr(syncer, "_open_url",
                        lambda u, h, t: FakeResponse(200, b"old", {"ETag": "e1"}))
    http_get(url, cache_dir=cache_dir)
    def always_fail(u, h, t):
        raise OSError("network down")
    monkeypatch.setattr(syncer, "_open_url", always_fail)
    assert http_get(url, cache_dir=cache_dir) == b"old"


def test_http_get_raises_without_cache(cache_dir: Path, monkeypatch):
    monkeypatch.setattr(syncer, "_open_url",
                        lambda u, h, t: (_ for _ in ()).throw(OSError("down")))
    with pytest.raises(SyncError):
        http_get("https://example.test/x.json", cache_dir=cache_dir)


def test_download_file_streams_and_uses_cache(cache_dir: Path, tmp_path: Path,
                                              monkeypatch):
    """流式下载：大 zip 分块写盘；304 时复制缓存体。"""
    url = "https://example.test/all.zip"
    payload = b"ZIPDATA" * 1000
    monkeypatch.setattr(syncer, "_open_url",
                        lambda u, h, t: FakeResponse(200, payload, {"ETag": "z1"}))
    dest1 = tmp_path / "first.zip"
    assert download_file(url, dest1, cache_dir=cache_dir).read_bytes() == payload
    # 304 → 从缓存复制
    def not_modified(u, h, t):
        raise syncer.urllib.error.HTTPError(url, 304, "Not Modified", {}, io.BytesIO())
    monkeypatch.setattr(syncer, "_open_url", not_modified)
    dest2 = tmp_path / "second.zip"
    download_file(url, dest2, cache_dir=cache_dir)
    assert dest2.read_bytes() == payload
    # 网络失败 → 缓存降级
    monkeypatch.setattr(syncer, "_open_url",
                        lambda u, h, t: (_ for _ in ()).throw(OSError("down")))
    dest3 = tmp_path / "third.zip"
    download_file(url, dest3, cache_dir=cache_dir)
    assert dest3.read_bytes() == payload


def test_github_tarball_streaming_cleans_up_temp(tmp_path: Path, monkeypatch):
    """tarball 流式落盘后，临时 .source.tar.gz 不残留 staging。"""
    staging = tmp_path / "staging"
    staging.mkdir()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in {"repo/rules/a.yaml": b"id: a", "repo/README.md": b"readme"}.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    payload = buf.getvalue()
    monkeypatch.setattr(syncer, "_open_url",
                        lambda u, h, t: FakeResponse(200, payload, {"ETag": "t1"}))
    out = _fetch_github_tarball({"url": "https://example.test/rules.tar.gz",
                                 "strip_components": 1}, None, staging)
    assert set(out) == {"rules/a.yaml", "README.md"}
    assert not (staging / ".source.tar.gz").exists()


def test_malicious_tarball_streaming_cleans_up_temp(tmp_path: Path, monkeypatch):
    """malicious-packages tarball 流式落盘解析后，临时 tar 不残留 staging。"""
    staging = tmp_path / "staging"
    staging.mkdir()
    buf = io.BytesIO()
    import tarfile
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, doc in {
            "main/osv/malicious/GHSA-xxxx.json": {
                "affected": [{"package": {"ecosystem": "PyPI", "name": "evil-pkg"}}]},
            "main/osv/malicious/GHSA-yyyy.json": {
                "affected": [{"package": {"ecosystem": "npm", "name": "evil-npm"}}]},
            "main/README.md": {"readme": True},
        }.items():
            data = json.dumps(doc).encode()
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    payload = buf.getvalue()
    monkeypatch.setattr(syncer, "_open_url",
                        lambda u, h, t: FakeResponse(200, payload, {"ETag": "m1"}))
    out = _fetch_malicious({}, None, staging)
    raw = out["malicious_packages.json"]
    content = json.loads(raw.read() if isinstance(raw, Path) else raw)
    assert {"pypi": "evil-pkg", "npm": "evil-npm"} == {
        p["ecosystem"]: p["name"] for p in content["packages"]}
    assert content["source"] == "ossf-malicious-packages"
    assert not (staging / ".osv-malicious.tar.gz").exists()


def test_epss_top_configurable(tmp_path: Path, monkeypatch):
    """upstream.epss_top 控制保留条数。"""
    import gzip
    lines = ["cve,epss,percentile"] + [
        f"CVE-2026-{i:04d},{1 - i/1000:.6f},{1 - i/1000:.6f}" for i in range(100)]
    gz = gzip.compress("\n".join(lines).encode())
    captured: dict[str, Any] = {}

    def fake_open(u, h, t):
        captured["url"] = u
        return FakeResponse(200, gz, {})

    monkeypatch.setattr(syncer, "_open_url", fake_open)
    out = syncer._fetch_epss({"epss_top": 10}, None)
    payload = json.loads(out["epss-top.json"])
    assert len(payload["top"]) == 10
    assert payload["top"][0]["cve"] == "CVE-2026-0000"


def test_download_file_aborts_when_exceeding_max(tmp_path: Path, monkeypatch):
    """安全护栏：超过 max_bytes 的响应被中止且半成品不残留（防磁盘写满）。"""
    url = "https://example.test/huge.zip"
    # 路径一：Content-Length 声明即超限，未开始写盘
    monkeypatch.setattr(syncer, "_open_url", lambda u, h, t: FakeResponse(
        200, b"x", {"Content-Length": str(10 * 1024 * 1024)}))
    dest = tmp_path / "huge.zip"
    with pytest.raises(SyncError):
        download_file(url, dest, max_bytes=1024)
    assert not dest.exists()
    # 路径二：声明在限内但实际写入超限，.part 被清理
    monkeypatch.setattr(syncer, "_open_url", lambda u, h, t: FakeResponse(
        200, b"x" * 3000, {}))
    with pytest.raises(SyncError):
        download_file(url, dest, max_bytes=1024)
    assert not dest.exists()
    assert not dest.with_suffix(dest.suffix + ".part").exists()


def test_run_sync_partial_failure_keeps_good_sources(tmp_path: Path, monkeypatch):
    """composite/platform 多源：个别源失败不影响其他源入库。"""
    staging = tmp_path / "staging"
    # 注意：必须替换 PLATFORM_SOURCES 中的引用（模块属性替换不影响 dict 内已存的函数对象）
    def _kev_down(cfg, cache):
        raise OSError("kev down")

    monkeypatch.setitem(syncer.PLATFORM_SOURCES, "kev", _kev_down)
    monkeypatch.setitem(syncer.PLATFORM_SOURCES, "license",
                        lambda cfg, cache: {"platform/license_db.json": b'{"licenses":[]}'})
    result = run_sync({"type": "platform", "sources": ["kev", "license"]}, staging)
    assert result["written"] == ["platform/license_db.json"]
    assert len(result["failed"]) == 1
    assert result["failed"][0]["source"] == "platform/kev"
    assert (staging / "platform" / "license_db.json").is_file()
