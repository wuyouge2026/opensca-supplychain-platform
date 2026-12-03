"""A-04 后续加固测试：上传制品的「假成功」防线与 7z 支持。

背景（实测任务 98）：dcg-release-20261110.7z 上传后，.7z 不在解压白名单，
被当普通文件直接扫 → opensca-cli/trivy/osv 扫的是 7z 二进制本身 →
任务 COMPLETED 100% 但 0 组件 0 发现——界面上和「很干净」一模一样，
是最难从现象反推的误判。

这里钉住四件事：
1. 已知压缩格式（zip/tar/7z）解压后作为扫描目标——真扫内容；
2. 「可解压但解出来是空」→ 明确报错，拒绝产出 0 条假象；
3. 「大体积未知二进制」（疑似压缩包但格式不认识）→ 明确报错并提示支持格式，
   绝不静默当普通文件扫；
4. .7z 进白名单并能正确解包（py7zr，zip-slip 校验同口径）。
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from opensca_scanner.service.scanner_runtime import ScannerRuntime


def _runtime(monkeypatch: pytest.MonkeyPatch, payload: bytes) -> ScannerRuntime:
    """构造一个 _download_input 直接回内存内容的 runtime。

    真实 _download_input(object_key, work_dir) 的第二个参数是**目录**，
    它自己拼 object_key.name 作为落地文件路径。fake 必须模拟同一契约：
    往 destination / Path(object_key).name 写字节。
    """
    runtime = ScannerRuntime()

    def fake_download(object_key: str, destination: Path) -> Path:
        target = destination / Path(object_key).name
        target.write_bytes(payload)
        return target

    monkeypatch.setattr(runtime, "_download_input", fake_download)
    return runtime


def _req(object_key: str = "uploads/x/source.bin"):
    from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest

    return ScannerTaskCreateRequest(
        business_task_id="biz-x",
        output_prefix="results/biz-x",
        input_object_key=object_key,
    )


# ── 1. 大体积未知二进制：拒绝，不静默扫 ────────────────────────────────


def test_unknown_binary_rejected_when_large(tmp_path, monkeypatch) -> None:
    """疑似压缩包但格式不认识（大文件）→ ValueError 可读提示，不假成功。

    两条拒绝路径都算通过（都把 500 转成了可读的业务错误）：
    - 无 .7z 后缀的大文件 → 白名单外拒绝（"不支持的制品格式"）
    - 文件名伪装成 .7z 但内容损坏 → Bad7zFile 转换（"制品不是有效的 7z 包"）
    """
    runtime = _runtime(monkeypatch, b"RAR5-MAGIC-BYTES-NOT-SUPPORTED" + b"\x00" * (65 * 1024 * 1024))
    with pytest.raises(ValueError) as exc_info:
        runtime._resolve_project_input(_req("uploads/x/source.bin"), tmp_path)
    message = str(exc_info.value)
    assert ("不支持的制品格式" in message) or ("制品不是有效的" in message), message


def test_fake_7z_bad_file_rejected(tmp_path, monkeypatch) -> None:
    """文件名伪装成 .7z 但内容损坏 → ValueError（不 500）。"""
    runtime = _runtime(monkeypatch, b"RAR5-MAGIC-BYTES-NOT-SUPPORTED" + b"\x00" * (65 * 1024 * 1024))
    with pytest.raises(ValueError, match="制品不是有效的 7z 包"):
        runtime._resolve_project_input(_req("uploads/x/source.7z"), tmp_path)


def test_small_unknown_binary_still_scanned_as_file(tmp_path, monkeypatch) -> None:
    """小体积未知文件（如真实安装包本体、PDF）维持原行为：当普通文件扫。"""
    runtime = _runtime(monkeypatch, b"PK\x03\x04-not-really-zip-but-small")
    target = runtime._resolve_project_input(_req("uploads/x/source.bin"), tmp_path)
    assert target.is_file()


# ── 2. 已知压缩包解出来是空：拒绝 ──────────────────────────────────────


def test_empty_archive_rejected(tmp_path, monkeypatch) -> None:
    """zip 里没有任何文件 → ValueError，不产出 0 条假象。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        pass  # 空包
    runtime = _runtime(monkeypatch, buf.getvalue())
    with pytest.raises(ValueError, match="解压后为空"):
        runtime._resolve_project_input(_req("uploads/x/empty.zip"), tmp_path)


def test_archive_with_only_empty_dirs_rejected(tmp_path, monkeypatch) -> None:
    """zip 里只有空目录（无任何实体文件）→ ValueError。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(zipfile.ZipInfo("only-dir/"), b"")
    runtime = _runtime(monkeypatch, buf.getvalue())
    with pytest.raises(ValueError, match="解压后为空"):
        runtime._resolve_project_input(_req("uploads/x/dirs.zip"), tmp_path)


def test_nested_single_dir_still_unwrapped(tmp_path, monkeypatch) -> None:
    """zip 包一层目录（GitHub 导出式）→ 解包后剥壳返回内层目录（原行为保持）。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("repo-1.0/package.json", '{"name": "demo"}')
        zf.writestr("repo-1.0/requirements.txt", "flask==2.0\n")
    runtime = _runtime(monkeypatch, buf.getvalue())
    target = runtime._resolve_project_input(_req("uploads/x/repo.zip"), tmp_path)
    assert target.is_dir()
    assert (target / "package.json").is_file()


# ── 3. 7z 支持 ────────────────────────────────────────────────────────


def test_7z_suffix_in_archive_whitelist() -> None:
    """.7z 必须在解压白名单里（防再次被当普通文件扫）。"""
    assert ".7z" in ScannerRuntime._ARCHIVE_SUFFIXES


def test_7z_archive_extracted(tmp_path, monkeypatch) -> None:
    """真实 7z 包 → 解出内容并返回项目目录。"""
    py7zr = pytest.importorskip("py7zr")
    # 生成一个最小 7z 包
    payload_dir = tmp_path / "payload"
    payload_dir.mkdir()
    (payload_dir / "requirements.txt").write_text("flask==2.0\n", encoding="utf-8")
    (payload_dir / "package.json").write_text('{"name": "demo"}', encoding="utf-8")
    seven_z = tmp_path / "sample.7z"
    with py7zr.SevenZipFile(seven_z, "w") as archive:
        archive.writeall(payload_dir, "sample")

    runtime = _runtime(monkeypatch, seven_z.read_bytes())
    target = runtime._resolve_project_input(_req("uploads/x/sample.7z"), tmp_path)
    assert target.is_dir()
    assert (target / "requirements.txt").is_file()


def test_7z_unsafe_member_rejected(tmp_path, monkeypatch) -> None:
    """7z 内含路径穿越成员 → ValueError（zip-slip 校验同口径）。"""
    py7zr = pytest.importorskip("py7zr")
    payload_dir = tmp_path / "payload2"
    payload_dir.mkdir()
    evil = payload_dir / "evil.txt"
    evil.write_text("x", encoding="utf-8")
    seven_z = tmp_path / "evil.7z"
    with py7zr.SevenZipFile(seven_z, "w") as archive:
        archive.writeall(payload_dir, "../evil-target")

    runtime = _runtime(monkeypatch, seven_z.read_bytes())
    with pytest.raises(ValueError, match="[Uu]nsafe"):
        runtime._resolve_project_input(_req("uploads/x/evil.7z"), tmp_path)

