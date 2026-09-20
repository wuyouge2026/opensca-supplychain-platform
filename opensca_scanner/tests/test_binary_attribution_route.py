"""二进制分析路由的接入测试：类型识别（含 PE/Mach-O）、制品拆解、归属接线。

这些用例验的是"接口层有没有把 L1 归属真正接上"，而不是算法本身（算法口径在
`test_binary_fingerprint.py` 里锁）。用 monkeypatch 注入内存索引，避免依赖真实指纹库。
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from opensca_scanner.core.analysis.binary_fingerprint import FileRef, sha256_bytes
from opensca_scanner.service import binary as binary_service


def _make_jar(tmp_path: Path, members: dict[str, bytes], name: str = "sample.jar") -> Path:
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as archive:
        for member, content in members.items():
            archive.writestr(member, content)
    return path


# ── 类型识别 ────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("content", "filename", "expected"),
    [
        (b"\x7fELF\x02\x01\x01\x00", "libx.so", "elf"),
        (b"MZ\x90\x00", "legacy.dll", "pe"),
        (b"\xcf\xfa\xed\xfe\x07\x00", "libx.dylib", "macho"),
        (b"\xca\xfe\xba\xbe\x00\x00", "fat.dylib", "macho"),
        (b"PK\x03\x04META-INF/MANIFEST.MF....a/B.class", "app.jar", "jar"),
        (b"PK\x03\x04" + b"x" * 100, "data.zip", "zip"),
        (b"\x1f\x8b\x08\x00", "firmware.img", "firmware"),
        (b"plain text", "notes.txt", "unknown"),
    ],
)
def test_detect_file_type(content: bytes, filename: str, expected: str) -> None:
    # PE/Mach-O 是 ③ 的目标物：以前会落到 unknown 而完全不做归属
    assert binary_service._detect_file_type(content, filename) == expected


# ── 制品拆解 ────────────────────────────────────────────────


def test_collect_file_refs_from_jar_keeps_hashes_and_detects_binaries(tmp_path: Path) -> None:
    jar = _make_jar(
        tmp_path,
        {
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            "a/B.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34",  # class 魔数
            "lib/native.so": b"\x7fELF\x02\x01\x01\x00",
            "bin/tool": b"\x7fELF\x02\x01\x01\x00-no-extension",  # 无后缀可执行文件
        },
    )

    refs = binary_service._collect_file_refs(jar, "jar")

    assert refs is not None
    by_path = {ref.path: ref for ref in refs}
    assert set(by_path) == {"META-INF/MANIFEST.MF", "a/B.class", "lib/native.so", "bin/tool"}
    assert by_path["lib/native.so"].sha256 == sha256_bytes(b"\x7fELF\x02\x01\x01\x00")
    assert by_path["bin/tool"].is_binary is True  # 靠内容魔数，不靠后缀


def test_collect_file_refs_returns_none_for_unsupported_container(tmp_path: Path) -> None:
    path = tmp_path / "fw.img"
    path.write_bytes(b"\x1f\x8b\x08\x00")

    assert binary_service._collect_file_refs(path, "firmware") is None


# ── 归属接线 ────────────────────────────────────────────────


class _StubIndex:
    """最小索引替身：只认一条 (path, sha256)。"""

    def __init__(self, path: str, sha256: str, component: str, version: str) -> None:
        self._sha = {sha256: (path, component, version)}
        self.stats = {"records": 1, "files": 1, "malformedRecords": 0}
        self.truncated_components: dict[str, int] = {}

    @property
    def size(self) -> int:
        return len(self._sha)

    def match(self, ref: FileRef):
        from opensca_scanner.core.analysis.binary_fingerprint import Match

        hit = self._sha.get(ref.sha256)
        if hit is None:
            return None
        matched_path, component, version = hit
        return Match(
            component=component,
            version=version,
            ecosystem="npm",
            confidence="hash",
            file_path=ref.path,
            matched_path=matched_path,
        )

    def basename_candidates(self, path: str) -> list:
        return []


def test_attribute_jar_matches_by_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b"\x7fELF-real-native-lib"
    jar = _make_jar(tmp_path, {"lib/x.so": payload, "README.md": b"text"})
    monkeypatch.setattr(binary_service, "_load_index", lambda: _StubIndex("lib/x.so", sha256_bytes(payload), "x-lib", "1.2.3"))

    attribution = binary_service._attribute(jar, "jar")

    assert attribution is not None
    assert attribution["matches"][0]["component"] == "x-lib"
    assert attribution["matches"][0]["confidence"] == "hash"
    assert attribution["evaluatedFiles"] == 1  # README.md 不在 L1 口径内
    assert attribution["notEvaluatedFiles"] == 1
    assert attribution["unrecognizedRatio"] == 0.0


def test_attribute_elf_matches_itself(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b"\x7fELF-standalone"
    path = tmp_path / "libz.so.1"
    path.write_bytes(payload)
    monkeypatch.setattr(
        binary_service, "_load_index", lambda: _StubIndex("libz.so.1", sha256_bytes(payload), "zlib", "1.3.1")
    )

    attribution = binary_service._attribute(path, "elf")

    assert attribution is not None
    assert attribution["components"][0]["component"] == "zlib"
    assert attribution["unrecognizedRatio"] == 0.0


def test_attribute_without_index_reports_not_ready(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "a.so"
    path.write_bytes(b"\x7fELFxx")
    monkeypatch.setattr(binary_service, "_load_index", lambda: None)

    attribution = binary_service._attribute(path, "elf")

    assert attribution is not None
    assert attribution["noFingerprintAvailable"] is True
    assert attribution["unrecognizedRatio"] is None  # 不写成 0.0
    assert "未就绪" in attribution["notice"]


def test_zip_without_binaries_gets_none_ratio(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive = tmp_path / "docs.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("a.txt", b"text")
        handle.writestr("b.json", io.BytesIO(b"{}").read())
    monkeypatch.setattr(binary_service, "_load_index", lambda: _StubIndex("x.so", "0" * 64, "x", "1.0.0"))

    attribution = binary_service._attribute(archive, "zip")

    assert attribution is not None
    assert attribution["evaluatedFiles"] == 0
    assert attribution["noFingerprintAvailable"] is True
    assert attribution["unrecognizedRatio"] is None