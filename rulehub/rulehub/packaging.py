"""更新包打包与校验。

包格式（tar.gz）：
  manifest.json          — 版本元信息 + 文件清单（path/size/sha256，增量包额外含 deletes）
  <相对路径>...          — 规则/特征文件

全量包 files 即完整清单；增量包 files 仅含新增/修改文件，deletes 为相对上一版本
被删除的路径列表。客户端应用顺序：先按 deletes 删除，再解包覆盖，最后原子替换。
"""

from __future__ import annotations

import hashlib
import json
import logging
import tarfile
from pathlib import Path

logger = logging.getLogger(__name__)

MANIFEST_NAME = "manifest.json"


def sha256_file(path: Path, bufsize: int = 1024 * 1024) -> str:
    """流式计算文件 sha256（规则库单文件可达数百 MB，避免整体载入内存）。"""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(bufsize):
            h.update(chunk)
    return h.hexdigest()


def compute_manifest(source_dir: Path) -> dict:
    """递归计算目录清单。

    Returns:
        {"files": [{"path","size","sha256"}...], "file_count", "total_size"}
        path 统一使用 POSIX 风格分隔符，保证跨平台包内容一致。
    """
    files: list[dict] = []
    root = Path(source_dir)
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        files.append({"path": rel, "size": p.stat().st_size,
                      "sha256": sha256_file(p)})
    return {"files": files, "file_count": len(files),
            "total_size": sum(f["size"] for f in files)}


def diff_manifests(base: dict, target: dict) -> dict:
    """计算两个版本清单的差异。

    Returns:
        {"files": [target 中新增/修改的条目], "deletes": [base 中被删除的相对路径]}
    """
    base_map = {f["path"]: f["sha256"] for f in base.get("files", [])}
    target_map = {f["path"]: f["sha256"] for f in target.get("files", [])}
    changed = [f for p, f in ((f["path"], f) for f in target.get("files", []))
               if base_map.get(p) != f["sha256"]]
    deleted = sorted(p for p in base_map if p not in target_map)
    return {"files": changed, "deletes": deleted}


def _write_manifest(tar: tarfile.TarFile, manifest: dict) -> None:
    import io
    data = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
    info = tarfile.TarInfo(name=MANIFEST_NAME)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def build_full_package(source_dir: Path, out_path: Path, channel: str, version: str,
                       notes: str = "") -> dict:
    """生成全量更新包。

    Returns:
        {"filename","sha256","size","manifest"}（manifest 含 full_package 字段）
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    base = compute_manifest(source_dir)
    manifest = {"channel": channel, "version": version, "kind": "full", "notes": notes,
                **base}
    with tarfile.open(out_path, "w:gz") as tar:
        _write_manifest(tar, manifest)
        for f in manifest["files"]:
            tar.add(Path(source_dir) / f["path"], arcname=f["path"])
    pkg = {"filename": out_path.name, "sha256": sha256_file(out_path),
           "size": out_path.stat().st_size}
    manifest["full_package"] = pkg
    return {"filename": pkg["filename"], "sha256": pkg["sha256"], "size": pkg["size"],
            "manifest": manifest}


def build_incremental_package(base_dir: Path, target_dir: Path, out_path: Path,
                              channel: str, version: str, base_version: str) -> dict:
    """生成增量更新包（相对 base_dir 版本的差异）。"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    diff = diff_manifests(compute_manifest(base_dir), compute_manifest(target_dir))
    target_total = compute_manifest(target_dir)["total_size"]
    manifest = {"channel": channel, "version": version, "kind": "incremental",
                "base_version": base_version, "file_count": len(diff["files"]),
                "total_size": sum(f["size"] for f in diff["files"]),
                "target_total_size": target_total,
                "files": diff["files"], "deletes": diff["deletes"]}
    with tarfile.open(out_path, "w:gz") as tar:
        _write_manifest(tar, manifest)
        for f in diff["files"]:
            tar.add(Path(target_dir) / f["path"], arcname=f["path"])
    return {"filename": out_path.name, "sha256": sha256_file(out_path),
            "size": out_path.stat().st_size, "manifest": manifest}


def read_package_manifest(package_path: Path) -> dict:
    """读取包内 manifest.json（不完整解包）。"""
    with tarfile.open(package_path, "r:gz") as tar:
        member = tar.extractfile(MANIFEST_NAME)
        if member is None:
            raise ValueError(f"更新包缺少 {MANIFEST_NAME}: {package_path.name}")
        return json.loads(member.read().decode("utf-8"))
