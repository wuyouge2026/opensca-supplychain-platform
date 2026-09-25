"""依赖类规则元数据 libpack 包的打包与回读测试。

为什么要「打包 → 回读」的往返测试：这条链路上每一步都**不会报错**——
文件放错目录、名字写错、快照格式没归一，表现都只是"规则 0 产出"或
"许可证全是未声明"。只有真正把包打出来、再让规则去读，才能证明通路成立。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from opensca_scanner.core import license_resolver
from opensca_scanner.service import license as license_service

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "pack_dependency_metadata_libpack.py"

_spec = importlib.util.spec_from_file_location("pack_dependency_metadata", SCRIPT)
assert _spec and _spec.loader
packer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(packer)


@pytest.fixture
def packed(tmp_path: Path) -> Path:
    """打一个含许可证快照的完整包。"""
    snapshot = tmp_path / "raw-snapshot.json"
    snapshot.write_text(
        json.dumps([{"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "license": "MIT"}]),
        encoding="utf-8",
    )
    out = tmp_path / "pkg"
    packer.main(
        [
            "--out",
            str(out),
            "--package-version",
            "2026.09.25-1",
            "--data-date",
            "2026-09-25",
            "--license-snapshot",
            str(snapshot),
        ]
    )
    return out


def test_manifest_sha256_matches_files(packed: Path) -> None:
    """manifest 的 sha256 必须与磁盘实际内容一致（apply-libpack.sh 靠它强校验）。"""
    manifest = json.loads((packed / "manifest.json").read_text(encoding="utf-8"))

    assert manifest["packageVersion"] == "2026.09.25-1"
    names = {item["name"] for item in manifest["components"]}
    assert names == {"eol-db", "spdx-license-list", "license-snapshot"}
    for item in manifest["components"]:
        payload = packed / item["path"]
        assert payload.exists(), item["path"]
        assert hashlib.sha256(payload.read_bytes()).hexdigest() == item["sha256"]
        assert item["dataDate"] == "2026-09-25"


def test_packed_eol_table_is_read_by_lifecycle_rule(packed: Path, monkeypatch) -> None:
    """包里的 platform/eol-db.json 必须真被生命周期规则读到。"""
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(packed / "platform"))

    from opensca_scanner.core.pipeline import create_default_pipeline

    pipeline = create_default_pipeline(enable_lifecycle_check=True)

    assert pipeline.data_readiness["eol_db"]["present"] is True
    rule = next(r for r in pipeline.rules if r.rule_id == "LIFECYCLE-001")
    packed_entries = json.loads((packed / "platform" / "eol-db.json").read_text(encoding="utf-8"))
    assert rule.eol_db == packed_entries


def test_packed_spdx_list_is_read_by_endpoint(packed: Path, monkeypatch) -> None:
    """包里的 platform/spdx-license-list.json 必须真被 SPDX 端点读到。"""
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(packed / "platform"))
    monkeypatch.setattr(license_service, "_SPDX_LIST_PATH", None)
    license_service._CACHE.clear()

    payload = license_service._load_list()

    assert payload is not None
    assert payload["licenses"], "清单不该为空"
    assert license_service._resolve_spdx_list_path() == packed / "platform" / "spdx-license-list.json"


def test_packed_license_snapshot_is_read_by_resolver(packed: Path, monkeypatch) -> None:
    """包里的 license-snapshot.json 必须真被许可证补全（快照通道）读到。"""
    monkeypatch.setenv("OPENSCA_LICENSE_SNAPSHOT", str(packed / "license-snapshot.json"))
    # 快照是模块级缓存：换快照必须重置，否则读到上一个用例的表
    monkeypatch.setattr(license_resolver, "_SNAPSHOT_CACHE", None)

    assert license_resolver.lookup_snapshot_license("lodash", "4.17.20", "npm") == ("MIT", "MIT")


def test_package_without_snapshot_is_still_valid(tmp_path: Path) -> None:
    """未提供快照时包仍应可用，只是不含该条目（缺失 ≠ 错误）。"""
    out = tmp_path / "pkg-no-snapshot"

    packer.main(["--out", str(out), "--package-version", "2026.09.25-2"])

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert {item["name"] for item in manifest["components"]} == {"eol-db", "spdx-license-list"}
    assert not (out / "license-snapshot.json").exists()


def test_empty_eol_table_is_rejected(tmp_path: Path) -> None:
    """空 EOL 表必须拒绝打包——否则现场只会看到"EOL 规则 0 产出"这类静默故障。"""
    empty = tmp_path / "empty-eol.json"
    empty.write_text("[]", encoding="utf-8")

    with pytest.raises(SystemExit, match="EOL 条目只有 0 条"):
        packer.main(["--out", str(tmp_path / "pkg"), "--eol-db", str(empty)])


def test_dry_run_does_not_write_output(tmp_path: Path) -> None:
    out = tmp_path / "pkg-dry"

    packer.main(["--out", str(out), "--dry-run"])

    assert not out.exists()


def test_activity_snapshot_uses_its_own_data_date(tmp_path: Path) -> None:
    """活跃度快照的 dataDate 必须取快照自带的采集日，而不是打包日。

    活跃度是实时量，快照必然陈旧——清单里的日期就是现场判断"数据有多旧"的唯一依据，
    填打包日会把陈旧数据伪装成当天数据。
    """
    snapshot = tmp_path / "activity.json"
    snapshot.write_text(
        json.dumps({"dataDate": "2026-08-01", "repos": {"acme/x": {"stars": 1}}}),
        encoding="utf-8",
    )
    out = tmp_path / "pkg-activity"

    packer.main(
        [
            "--out",
            str(out),
            "--package-version",
            "2026.09.25-3",
            "--data-date",
            "2026-09-25",
            "--activity-snapshot",
            str(snapshot),
        ]
    )

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    entry = next(item for item in manifest["components"] if item["name"] == "activity-snapshot")
    assert entry["dataDate"] == "2026-08-01"
    assert entry["path"] == "platform/activity-snapshot.json"
    payload = out / "platform" / "activity-snapshot.json"
    assert hashlib.sha256(payload.read_bytes()).hexdigest() == entry["sha256"]


def test_activity_snapshot_without_data_date_is_rejected(tmp_path: Path) -> None:
    """缺 dataDate 的活跃度快照必须拒绝打包（无法判定陈旧度）。"""
    snapshot = tmp_path / "activity.json"
    snapshot.write_text(json.dumps({"repos": {"acme/x": {"stars": 1}}}), encoding="utf-8")

    with pytest.raises(SystemExit, match="缺少 dataDate"):
        packer.main(["--out", str(tmp_path / "pkg"), "--activity-snapshot", str(snapshot)])
