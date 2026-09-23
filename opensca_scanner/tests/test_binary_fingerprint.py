"""二进制成分归属（L1 指纹匹配）的口径测试。

锁的是三条不变量的**输出形态**，因为这三条一旦含糊，报告就会撒谎：
① 分母只算可指纹匹配的文件；② 命中分强弱两档、歧义不算命中；
③ "没有可查的"（ratio=None）与"查了没查到"（ratio 有值）必须能区分。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opensca_scanner.core.analysis.binary_fingerprint import (
    Attribution,
    BinaryFingerprintIndex,
    FileRef,
    attribute_files,
    default_index_path,
    has_binary_magic,
    is_fingerprint_worthy,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _record(component: str, version: str, files: list[tuple[str, str]]) -> dict:
    return {
        "ecosystem": "npm",
        "component": component,
        "version": version,
        "purl": f"pkg:npm/{component}@{version}",
        "provenance": {
            "registry": "registry.npmjs.org",
            "sourceUrl": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
            "fetchedAt": "2026-09-20T09:00:00Z",
            "archiveSha256": "a" * 64,
            "archiveBytes": 1,
            "license": "",
        },
        "files": [{"path": path, "bytes": 10, "sha256": sha} for path, sha in files],
        "truncated": False,
        "filesTruncated": 0,
    }


def _index(*records: dict) -> BinaryFingerprintIndex:
    return BinaryFingerprintIndex({"schemaVersion": "1.0", "records": list(records), "skipped": []})


def _write_index(tmp_path: Path, *records: dict) -> Path:
    path = tmp_path / "db.json"
    path.write_text(
        json.dumps({"schemaVersion": "1.0", "generatedAt": "2026-09-20T09:00:00Z", "records": list(records)}),
        encoding="utf-8",
    )
    return path


# ── 索引加载 ────────────────────────────────────────────────


def test_load_index_and_stats(tmp_path: Path) -> None:
    path = _write_index(
        tmp_path,
        _record("axios", "1.7.7", [("dist/axios.js", "1" * 64), ("build/Release/a.node", "2" * 64)]),
    )
    index = BinaryFingerprintIndex.load(path)

    assert index.size == 2
    assert index.stats["records"] == 1
    assert index.stats["files"] == 2
    assert index.stats["malformedRecords"] == 0


def test_malformed_records_are_counted_not_swallowed() -> None:
    index = _index(
        _record("good", "1.0.0", [("lib/x.so", "3" * 64)]),
        {"component": "broken", "version": "1.0.0"},  # 缺 files
        {"ecosystem": "npm", "component": "y", "version": "1.0.0", "files": [{"path": "a.so"}]},  # 条目缺 sha256
    )

    assert index.stats["records"] == 3
    assert index.stats["malformedRecords"] == 2  # 不允许悄悄咽掉
    assert index.size == 1  # 好记录仍然可用


def test_load_if_available_returns_none_for_missing_file(tmp_path: Path) -> None:
    assert BinaryFingerprintIndex.load_if_available(tmp_path / "nope.json") is None


# ── 命中强度与歧义 ──────────────────────────────────────────


def test_hash_match_wins_over_filename_match() -> None:
    index = _index(
        _record("sharer", "0.0.1", [("lib/same.so", "9" * 64)]),  # 同名但哈希不同
        _record("real", "2.0.0", [("lib/other.so", "5" * 64)]),
    )

    match = index.match(FileRef(path="lib/same.so", sha256="5" * 64, is_binary=True))

    assert match is not None
    assert (match.component, match.version, match.confidence) == ("real", "2.0.0", "hash")


def test_unique_basename_match_is_weak_but_recorded() -> None:
    index = _index(_record("uniq", "3.0.0", [("lib/uniq.so", "6" * 64)]))

    match = index.match(FileRef(path="some/other/uniq.so", sha256="0" * 64, is_binary=True))

    assert match is not None
    assert match.confidence == "filename"  # 只能说明"像"，不能用于定版本


def test_ambiguous_basename_is_not_a_match() -> None:
    index = _index(
        _record("a", "1.0.0", [("lib/dup.so", "7" * 64)]),
        _record("b", "1.0.0", [("other/dup.so", "8" * 64)]),
    )

    assert index.match(FileRef(path="x/dup.so", sha256="0" * 64, is_binary=True)) is None

    attribution = attribute_files([FileRef(path="x/dup.so", sha256="0" * 64, is_binary=True)], index)
    assert attribution.ambiguous[0]["file"] == "x/dup.so"
    assert sorted(attribution.ambiguous[0]["candidates"]) == ["a@1.0.0", "b@1.0.0"]


# ── 分母口径与未识别比例 ────────────────────────────────────


def test_attribute_counts_only_evaluable_files() -> None:
    index = _index(_record("hit", "1.0.0", [("lib/hit.so", "a" * 64)]))
    attribution = attribute_files(
        [
            FileRef(path="lib/hit.so", sha256="a" * 64, is_binary=True),
            FileRef(path="index.js", sha256="b" * 64, is_binary=False),
            FileRef(path="README.md", sha256="c" * 64, is_binary=False),
        ],
        index,
    )

    assert attribution.evaluated == 1
    assert attribution.not_evaluated == ["index.js", "README.md"]  # 文本既不算命中也不算未识别
    assert attribution.unrecognized_ratio == 0.0


def test_unrecognized_ratio_math() -> None:
    index = _index(_record("hit", "1.0.0", [("lib/hit.so", "a" * 64)]))
    files = [FileRef(path="lib/hit.so", sha256="a" * 64, is_binary=True)]
    files += [FileRef(path=f"lib/miss{i}.so", sha256=f"{i}" * 64, is_binary=True) for i in range(1, 4)]

    attribution = attribute_files(files, index)

    assert attribution.evaluated == 4
    assert len(attribution.matches) == 1
    assert attribution.unrecognized_ratio == pytest.approx(0.75)
    assert "未识别不等于安全" in attribution.notice


def test_no_evaluable_files_yields_none_ratio_not_zero() -> None:
    index = _index(_record("hit", "1.0.0", [("lib/hit.so", "a" * 64)]))

    attribution = attribute_files([FileRef(path="index.js", sha256="b" * 64, is_binary=False)], index)

    # "没有可查的" ≠ "查了没查到"：这里必须是 None，否则会被读成"100% 已识别"
    assert attribution.no_fingerprint_available is True
    assert attribution.unrecognized_ratio is None
    assert "可选平台子包" in attribution.notice


def test_missing_index_is_reported_not_treated_as_clean() -> None:
    attribution = attribute_files([FileRef(path="lib/x.so", sha256="a" * 64, is_binary=True)], None)

    assert attribution.no_fingerprint_available is True
    assert attribution.unrecognized_ratio is None
    assert "未就绪" in attribution.notice
    assert attribution.matches == []


def test_extensionless_binary_is_evaluable_when_content_known() -> None:
    index = _index(_record("@esbuild/linux-x64", "0.23.1", [("bin/esbuild", "d" * 64)]))

    attribution = attribute_files([FileRef(path="bin/esbuild", sha256="d" * 64, is_binary=True)], index)

    assert attribution.evaluated == 1
    assert attribution.matches[0].component == "@esbuild/linux-x64"


def test_is_fingerprint_worthy_and_magic_helpers() -> None:
    assert is_fingerprint_worthy("lib/libz.so.1.2.11") is True
    assert is_fingerprint_worthy("bin/esbuild") is False  # 无后缀 → 需靠魔数
    assert has_binary_magic(b"\x7fELF\x02\x01") is True
    assert has_binary_magic(b"plain text") is False


# ── 组件去重与真实种子样本 ──────────────────────────────────


def test_components_dedup_keeps_strongest_confidence() -> None:
    index = _index(_record("multi", "1.0.0", [("lib/a.so", "e" * 64), ("lib/b.so", "f" * 64)]))
    attribution = attribute_files(
        [
            FileRef(path="lib/a.so", sha256="e" * 64, is_binary=True),   # hash
            FileRef(path="copy/b.so", sha256="0" * 64, is_binary=True),  # 同名唯一 → filename
        ],
        index,
    )

    assert len(attribution.components) == 1
    assert attribution.components[0]["component"] == "multi"
    assert attribution.components[0]["confidence"] == "hash"
    assert attribution.components[0]["matchedFiles"] == 1


def test_real_seed_index_matches_its_own_record() -> None:
    """对真实种子样本自洽性验收：库里任何一条文件的 (path, sha256) 都必须能哈希命中。

    这条用例把"采集侧写进去的"与"运行期读出来的"接上了——两边口径一旦漂移（例如
    路径规范化或哈希大小写不一致），这里会立刻红。
    """
    seed = default_index_path()
    if not seed.exists():
        pytest.skip(f"种子样本尚未生成：{seed}")

    payload = json.loads(seed.read_text(encoding="utf-8"))
    index = BinaryFingerprintIndex.load(seed)

    assert index.size > 1000
    sampled = 0
    for record in payload["records"]:
        for entry in record["files"][:3]:  # 抽样，避免用例过慢
            match = index.match(FileRef(path=entry["path"], sha256=entry["sha256"], is_binary=True))
            assert match is not None, f"{record['component']} 的文件未被自己命中: {entry['path']}"
            assert match.confidence == "hash"
            assert match.component == record["component"]
            sampled += 1
    assert sampled >= 100


def test_truncated_component_hit_is_flagged_in_notice() -> None:
    """命中组件在库内被截断收录时，未识别比例会被放大——必须在 notice 里点名。

    真实场景：log4j-core 的 jar 有 1213 个可指纹文件，库里该记录按 200 上限截断收录，
    于是大量"未匹配"其实只是"没收录"。不点名就会把样本口径问题读成"库外组件很多"。
    """
    record = _record("bigjar", "1.0.0", [("a/lib.so", "c" * 64)])
    record["truncated"] = True
    record["filesTruncated"] = 1013
    index = _index(record)

    attribution = attribute_files(
        [
            FileRef(path="a/lib.so", sha256="c" * 64, is_binary=True),
            FileRef(path="a/other.so", sha256="d" * 64, is_binary=True),
        ],
        index,
    )

    assert index.truncated_components == {"npm:bigjar@1.0.0": 1013}
    assert index.stats["truncatedComponents"] == 1
    assert attribution.unrecognized_ratio == pytest.approx(0.5)
    assert "截断收录" in attribution.notice
    assert "1013" in attribution.notice


def test_attribution_to_dict_shape_is_report_ready() -> None:
    attribution = Attribution(evaluated=2, unrecognized=["a.so"], unrecognized_ratio=0.5)

    payload = attribution.to_dict()

    for key in ("evaluatedFiles", "matchedFiles", "unrecognizedFiles", "notEvaluatedFiles",
                "unrecognizedRatio", "noFingerprintAvailable", "components", "notice"):
        assert key in payload
    assert payload["unrecognizedRatio"] == 0.5
