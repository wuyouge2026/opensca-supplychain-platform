"""Store 单元测试：版本入库、latest、包登记、任务状态。"""

from __future__ import annotations

from pathlib import Path

import pytest

from rulehub.store import Store


@pytest.fixture()
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "test.db")


def test_create_and_list_channels(store: Store):
    store.create_channel("platform", "sync", '{"type":"platform"}', "平台规则")
    store.create_channel("trivy-db", "upload", "{}", "Trivy 库")
    names = [c["name"] for c in store.list_channels()]
    assert names == ["platform", "trivy-db"]


def test_duplicate_channel_raises(store: Store):
    store.create_channel("platform", "sync", "{}", "")
    with pytest.raises(Exception):
        store.create_channel("platform", "sync", "{}", "")


def test_publish_and_latest_version(store: Store):
    store.create_channel("platform", "upload", "{}", "")
    manifest = {"files": [{"path": "a.json", "size": 1, "sha256": "x" * 64}],
                "file_count": 1, "total_size": 1,
                "full_package": {"filename": "full-v1.tar.gz", "sha256": "y" * 64,
                                 "size": 10}}
    store.publish_version("platform", "v1", manifest)
    store.publish_version("platform", "v2", manifest)
    assert store.latest_version("platform") == "v2"
    versions = store.list_versions("platform")
    assert [v["version"] for v in versions] == ["v2", "v1"]
    detail = store.get_version("platform", "v1")
    assert detail["manifest"]["file_count"] == 1


def test_prune_list_versions_before(store: Store):
    store.create_channel("platform", "upload", "{}", "")
    for i in range(7):
        store.publish_version("platform", f"v{i}", {"files": [], "file_count": 0,
                                                    "total_size": 0})
    max_id = store.max_version_id("platform")
    stale = store.list_versions_before("platform", max_id, keep=5)
    assert sorted(stale) == ["v0", "v1"]


def test_package_registration(store: Store):
    store.create_channel("platform", "upload", "{}", "")
    store.publish_version("platform", "v1", {"files": [], "file_count": 0,
                                             "total_size": 0,
                                             "full_package": {"filename": "full-v1.tar.gz",
                                                              "sha256": "y" * 64,
                                                              "size": 10}})
    store.register_package("platform", "v1", "incremental", "v0",
                           "incr-v0-to-v1.tar.gz", "z" * 64, 5)
    full = store.get_package("platform", "v1", "full", "")
    assert full["filename"] == "full-v1.tar.gz"
    incr = store.get_package("platform", "v1", "incremental", "v0")
    assert incr["size"] == 5
    assert store.get_package("platform", "v1", "incremental", "v9") == {}


def test_job_lifecycle(store: Store):
    job_id = store.create_job("platform", "sync")
    job = store.get_job(job_id)
    assert job["status"] == "running"
    store.finish_job(job_id, "done", "拉取 3 个文件")
    job = store.get_job(job_id)
    assert job["status"] == "done"
    assert "3" in job["detail"]
    assert job["finished_at"]
