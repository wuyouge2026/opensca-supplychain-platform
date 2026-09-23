"""二进制指纹采集器与契约的约束测试（P1 ③ 第一步）。

**这些用例锁的不是"能跑通"，而是契约红线**：
① 只认二进制/字节码（纯文本不进二进制指纹表）；
② 出处三件套（sourceUrl/fetchedAt/archiveSha256）缺一不可——缺了这条，指纹就无法被第三方复核；
③ 没有指纹文件的组件**如实跳过**，不给空记录充数；
④ 截断必须显式（`truncated` + `filesTruncated`），静默截断会把"没采全"伪装成"采全了"；
⑤ 跳过必须写原因（不静默丢弃）；
⑥ 已经产出的种子样本必须能通过同一套校验（契约对真实数据的约束，而不是只对造出来的假数据成立）。
"""

from __future__ import annotations

import importlib.util
import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_PATH = REPO_ROOT / "scripts" / "collect_binary_fingerprints.py"
SEED_PATH = REPO_ROOT / "opensca_scanner" / "opensca_scanner" / "rules" / "binary-fingerprints.seed.json"
SCHEMA_PATH = REPO_ROOT / "opensca_scanner" / "opensca_scanner" / "rules" / "binary-fingerprint.schema.json"
TARGETS_PATH = REPO_ROOT / "scripts" / "binary-fingerprint-targets.json"


def _load_collector() -> Any:
    """把采集脚本当模块加载。

    采集脚本刻意放在 scripts/ 而不是运行包里（它是**离线数据工程工具**，不是扫描时依赖），
    因此用 spec 加载，避免为了测试去改包结构。
    """
    spec = importlib.util.spec_from_file_location("collect_binary_fingerprints", COLLECTOR_PATH)
    assert spec and spec.loader, f"无法加载采集脚本: {COLLECTOR_PATH}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


collector = _load_collector()


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _tgz_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def _provenance(**overrides: Any) -> dict[str, Any]:
    base = {
        "registry": "registry.npmjs.org",
        "sourceUrl": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
        "fetchedAt": "2026-09-20T09:00:00Z",
        "archiveSha256": "a" * 64,
        "archiveBytes": 1024,
        "license": "",
    }
    base.update(overrides)
    return base


def _payload(**overrides: Any) -> dict[str, Any]:
    record = {
        "ecosystem": "npm",
        "component": "x",
        "version": "1.0.0",
        "purl": "pkg:npm/x@1.0.0",
        "provenance": _provenance(),
        "files": [{"path": "lib/x.so", "bytes": 10, "sha256": "b" * 64}],
        "truncated": False,
        "filesTruncated": 0,
    }
    base = {
        "schemaVersion": "1.0",
        "generatedAt": "2026-09-20T09:00:00Z",
        "generator": "collect_binary_fingerprints.py",
        "sourceNote": "真实制品",
        "limits": {"maxArchiveBytes": 26214400, "maxFilesPerRecord": 200},
        "stats": {"targets": 1, "records": 1, "skipped": 0, "files": 1, "archiveBytes": 1024},
        "records": [record],
        "skipped": [],
    }
    base.update(overrides)
    return base


# ── ① 只有二进制/字节码进指纹表 ──────────────────────────────


@pytest.mark.parametrize(
    "path",
    [
        "lib/libz.so",
        "lib/libz.so.1",
        "lib/libz.so.1.2.11",
        "native/module.node",
        "win/foo.DLL",
        "mac/lib.dylib",
        "classes/com/x/App.class",
        "lib/guava.jar",
        "lib/static.a",
        "mingw/libfoo.dll.a",
        "bin/tool.exe",
    ],
)
def test_is_fingerprint_worthy_accepts_binaries(path: str) -> None:
    assert collector.is_fingerprint_worthy(path) is True


@pytest.mark.parametrize(
    "path",
    ["index.js", "app.mjs", "mod.py", "data.json", "readme.md", "LICENSE", "notes.so.txt", ""],
)
def test_is_fingerprint_worthy_rejects_text(path: str) -> None:
    # 纯文本属于源码级/代码克隆（L3）的输入，混进"二进制成分"会让口径失真
    assert collector.is_fingerprint_worthy(path) is False


def test_normalize_member_path_rejects_traversal() -> None:
    assert collector.normalize_member_path("package/../../evil.so") == ""
    assert collector.normalize_member_path("/abs/x.so") == "abs/x.so"  # 前导 / 被去掉，随后仍相对
    assert collector.normalize_member_path("package\\lib\\x.so") == "package/lib/x.so"


# ── ②/③/④ 记录组装：只收指纹文件、无则跳过、截断显式 ──────────


def test_build_record_keeps_only_fingerprint_files_from_zip() -> None:
    data = _zip_bytes({"lib/x.so": b"binary", "lib/y.js": b"text", "native/n.node": b"native"})
    record, reason = collector.build_record(
        "npm", "x", "1.0.0", "pkg:npm/x@1.0.0", _provenance(), collector.iter_archive_files(data, "npm"), 200
    )

    assert reason is None and record is not None
    paths = [entry["path"] for entry in record["files"]]
    assert paths == ["lib/x.so", "native/n.node"]  # 纯 JS 不收，且按路径排序
    assert record["truncated"] is False and record["filesTruncated"] == 0
    first = record["files"][0]
    assert first["bytes"] == len(b"binary")
    assert first["sha256"] == collector.sha256_hex(b"binary")


def test_build_record_strips_npm_tarball_prefix() -> None:
    data = _tgz_bytes({"package/build/Release/z.node": b"binary", "package/index.js": b"text"})
    record, reason = collector.build_record(
        "npm", "z", "2.0.0", "pkg:npm/z@2.0.0", _provenance(), collector.iter_archive_files(data, "npm"), 200
    )

    assert reason is None and record is not None
    assert [entry["path"] for entry in record["files"]] == ["build/Release/z.node"]


def test_build_record_without_fingerprint_files_is_skipped() -> None:
    data = _zip_bytes({"index.js": b"text", "README.md": b"text"})
    record, reason = collector.build_record(
        "npm", "purejs", "3.0.0", "pkg:npm/purejs@3.0.0", _provenance(),
        collector.iter_archive_files(data, "npm"), 200,
    )

    # 如实体现"它不提供二进制证据"，而不是给一条空记录充数
    assert record is None
    assert reason == "no_fingerprint_files"


def test_has_binary_magic_accepts_extensionless_executables() -> None:
    # 实测：@esbuild/linux-x64 的 bin/esbuild、@biomejs 的 biome、@ffmpeg-installer 的 ffmpeg 都无后缀
    assert collector.has_binary_magic(b"\x7fELF\x02\x01\x01\x00") is True
    assert collector.has_binary_magic(b"MZ\x90\x00") is True
    assert collector.has_binary_magic(b"\xcf\xfa\xed\xfe\x07\x00") is True  # Mach-O 64
    assert collector.has_binary_magic(b"just some text") is False
    assert collector.has_binary_magic(b"") is False


def test_build_record_keeps_extensionless_elf_binary() -> None:
    data = _zip_bytes({"bin/esbuild": b"\x7fELF\x02\x01\x01\x00rest", "lib/index.js": b"text"})
    record, reason = collector.build_record(
        "npm", "@esbuild/linux-x64", "0.23.1", "pkg:npm/@esbuild/linux-x64@0.23.1",
        _provenance(), collector.iter_archive_files(data, "npm"), 200,
    )

    assert reason is None and record is not None
    assert [entry["path"] for entry in record["files"]] == ["bin/esbuild"]


def test_build_record_truncates_explicitly() -> None:
    data = _zip_bytes({f"lib/lib{i}.so": b"x" for i in range(5)})
    record, reason = collector.build_record(
        "pypi", "big", "1.0.0", "pkg:pypi/big@1.0.0", _provenance(),
        collector.iter_archive_files(data, "pypi"), 2,
    )

    assert reason is None and record is not None
    assert len(record["files"]) == 2
    assert record["truncated"] is True
    assert record["filesTruncated"] == 3  # 被截掉的必须写明，不能静默丢


# ── ⑤ 契约校验：出处、统计、跳过原因 ────────────────────────


def test_validate_payload_accepts_minimal_valid_payload() -> None:
    assert collector.validate_payload(_payload()) == []


def test_validate_payload_requires_provenance_triplet() -> None:
    payload = _payload()
    del payload["records"][0]["provenance"]["sourceUrl"]
    payload["records"][0]["provenance"]["archiveSha256"] = "not-a-hash"

    problems = collector.validate_payload(payload)

    assert any("sourceUrl" in problem for problem in problems)
    assert any("archiveSha256" in problem for problem in problems)


def test_validate_payload_requires_license_field_even_when_empty() -> None:
    payload = _payload()
    del payload["records"][0]["provenance"]["license"]

    problems = collector.validate_payload(payload)

    # 允许空串（不猜），但不允许"字段消失"——否则无法区分"取不到"与"忘了取"
    assert any("license" in problem for problem in problems)


def test_validate_payload_rejects_duplicate_record() -> None:
    payload = _payload()
    payload["records"].append(json.loads(json.dumps(payload["records"][0])))
    payload["stats"].update({"targets": 2, "records": 2, "files": 2, "archiveBytes": 2048})

    problems = collector.validate_payload(payload)

    assert any("记录重复" in problem for problem in problems)


def test_validate_payload_rejects_stats_mismatch() -> None:
    payload = _payload()
    payload["stats"]["files"] = 99

    problems = collector.validate_payload(payload)

    assert any(problem.startswith("stats.files") for problem in problems)


def test_validate_payload_rejects_empty_files_and_path_traversal() -> None:
    payload = _payload()
    payload["records"][0]["files"] = []

    problems = collector.validate_payload(payload)
    assert any("files 不能为空" in problem for problem in problems)

    payload = _payload()
    payload["records"][0]["files"][0]["path"] = "../escape.so"
    problems = collector.validate_payload(payload)
    assert any("相对路径" in problem for problem in problems)


def test_validate_payload_rejects_skip_without_reason() -> None:
    payload = _payload()
    payload["skipped"] = [{"ecosystem": "npm", "component": "x", "version": "9.9.9", "reason": "  "}]
    payload["stats"].update({"targets": 2, "skipped": 1})

    problems = collector.validate_payload(payload)

    assert any("禁止静默丢弃" in problem for problem in problems)


# ── ⑥ 对真实产出的约束 ──────────────────────────────────────


def test_schema_file_is_valid_json_with_expected_id() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["schemaVersion"]["const"] == "1.0"
    assert "records" in schema["required"] and "skipped" in schema["required"]


def test_target_list_entries_are_wellformed() -> None:
    targets = json.loads(TARGETS_PATH.read_text(encoding="utf-8"))["targets"]
    assert len(targets) >= 50, "目标清单至少要能支撑 50 个组件的样本"
    for entry in targets:
        assert entry["ecosystem"] in {"npm", "pypi", "maven"}, entry
        assert entry["component"] and entry["version"], entry


def test_committed_seed_sample_satisfies_contract() -> None:
    if not SEED_PATH.exists():  # 全新检出、尚未采集时跳过（采集后必须存在）
        pytest.skip(f"种子样本尚未生成：{SEED_PATH}")

    payload = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    problems = collector.validate_payload(payload)

    assert problems == [], f"已产出的种子样本违反契约：{problems[:5]}"
    assert 50 <= payload["stats"]["records"] <= 200, (
        f"种子样本应为 50–200 条真实记录，实际 {payload['stats']['records']}"
    )
    assert payload["stats"]["files"] > payload["stats"]["records"], "指纹文件总数应多于记录数"
