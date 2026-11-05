"""packaging 模块单元测试：清单计算、全量/增量打包、diff 正确性。"""

from __future__ import annotations

from pathlib import Path

import pytest

from rulehub.packaging import (build_full_package, build_incremental_package,
                               compute_manifest, diff_manifests, read_package_manifest,
                               sha256_file)


@pytest.fixture()
def source_dir(tmp_path: Path) -> Path:
    d = tmp_path / "src"
    (d / "sub").mkdir(parents=True)
    (d / "cn_vuln_db.json").write_text('{"items": [1, 2, 3]}', encoding="utf-8")
    (d / "sub" / "kev.json").write_text('{"v": []}', encoding="utf-8")
    (d / "binary.db").write_bytes(b"\x00\x01\x02" * 1000)
    return d


def test_compute_manifest_counts_and_paths(source_dir: Path):
    m = compute_manifest(source_dir)
    paths = [f["path"] for f in m["files"]]
    assert paths == ["binary.db", "cn_vuln_db.json", "sub/kev.json"]
    assert m["file_count"] == 3
    assert m["total_size"] == sum(f["size"] for f in m["files"])
    for f in m["files"]:
        assert len(f["sha256"]) == 64


def test_sha256_file_matches_hashlib(source_dir: Path):
    import hashlib
    target = source_dir / "binary.db"
    assert sha256_file(target) == hashlib.sha256(target.read_bytes()).hexdigest()


def test_diff_manifests_add_modify_delete(source_dir: Path, tmp_path: Path):
    base_m = compute_manifest(source_dir)
    target = tmp_path / "tgt"
    (target / "sub").mkdir(parents=True)
    (target / "cn_vuln_db.json").write_text('{"items": [9]}', encoding="utf-8")  # 修改
    (target / "sub" / "kev.json").write_text('{"v": []}', encoding="utf-8")      # 不变
    (target / "new.json").write_text("{}", encoding="utf-8")                     # 新增
    # binary.db 被删除
    target_m = compute_manifest(target)
    diff = diff_manifests(base_m, target_m)
    paths = [f["path"] for f in diff["files"]]
    assert set(paths) == {"cn_vuln_db.json", "new.json"}
    assert diff["deletes"] == ["binary.db"]
    # 反向 diff：deletes 为新增
    rev = diff_manifests(target_m, base_m)
    assert rev["deletes"] == ["new.json"]


def test_full_package_roundtrip(source_dir: Path, tmp_path: Path):
    out = tmp_path / "pkg" / "full.tar.gz"
    pkg = build_full_package(source_dir, out, channel="platform", version="v1")
    assert out.is_file()
    assert pkg["filename"] == "full.tar.gz"
    assert pkg["manifest"]["file_count"] == 3
    m = read_package_manifest(out)
    assert m["version"] == "v1"
    assert m["kind"] == "full"


def test_incremental_package_roundtrip(tmp_path: Path):
    import shutil
    base = tmp_path / "base"
    target = tmp_path / "target"
    base.mkdir()
    (base / "a.json").write_text("A", encoding="utf-8")
    shutil.copytree(base, target)
    (target / "a.json").write_text("A2", encoding="utf-8")
    (target / "c.json").write_text("C", encoding="utf-8")

    out = tmp_path / "incr.tar.gz"
    pkg = build_incremental_package(base, target, out, "ch", "v2", "v1")
    m = read_package_manifest(out)
    assert m["kind"] == "incremental"
    assert m["base_version"] == "v1"
    assert pkg["manifest"]["deletes"] == []


def test_incremental_diff_content(tmp_path: Path):
    base = tmp_path / "base"
    target = tmp_path / "target"
    base.mkdir()
    target.mkdir()
    (base / "a.json").write_text("A", encoding="utf-8")
    (base / "b.json").write_text("B", encoding="utf-8")
    (target / "a.json").write_text("A2", encoding="utf-8")
    (target / "c.json").write_text("C", encoding="utf-8")
    out = tmp_path / "incr.tar.gz"
    pkg = build_incremental_package(base, target, out, "ch", "v2", "v1")
    paths = {f["path"] for f in pkg["manifest"]["files"]}
    assert paths == {"a.json", "c.json"}
    assert pkg["manifest"]["deletes"] == ["b.json"]
    # 增量包实际只含变更文件 + manifest
    import tarfile
    with tarfile.open(out, "r:gz") as tar:
        names = set(tar.getnames())
    assert names == {"manifest.json", "a.json", "c.json"}
