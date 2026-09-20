"""二进制制品分析路由。

支持自动检测上传文件的类型（JAR/WAR/固件/Docker 镜像），
路由到对应的分析引擎。
"""

import logging
import os
import uuid
import zipfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from opensca_scanner.core.analysis.binary_fingerprint import (
    BinaryFingerprintIndex,
    FileRef,
    attribute_files,
    default_index_path,
    has_binary_magic,
    sha256_bytes,
)
from opensca_scanner.core.engines.firmware_engine import FirmwareAnalysisEngine
from opensca_scanner.core.engines.osvscanner_engine import OSVScannerEngine
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/binary", tags=["二进制制品分析"])

# 存储目录
BINARY_DIR = Path("data/binary")
BINARY_DIR.mkdir(parents=True, exist_ok=True)

# ── 文件魔数检测 ──────────────────────────

JAR_MAGIC = b"PK\x03\x04"
GZIP_MAGIC = b"\x1f\x8b"
BZIP_MAGIC = b"\x42\x5a"
ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"
MACHO_MAGICS = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")

JAR_INDICATORS = [
    b"META-INF/MANIFEST.MF",
    b"META-INF/maven/",
]


def _detect_file_type(data: bytes, filename: str) -> str:
    """通过魔数和文件名检测文件类型。

    Returns:
        "jar", "war", "zip", "firmware", "elf", "pe", "macho", "unknown"
    """
    ext = Path(filename).suffix.lower()

    # 文件名后缀检测
    if ext in (".jar",):
        return "jar"
    if ext in (".war", ".ear", ".sar"):
        return "war"
    if ext in (".bin", ".img", ".ubi", ".squashfs", ".fw"):
        return "firmware"

    # JAR/WAR 魔数检测（PK = ZIP 格式）
    if data[:4] == JAR_MAGIC:
        if b"META-INF/MANIFEST.MF" in data[:2048]:
            if b".class" in data[:4096]:
                return "jar"
            return "war"
        return "zip"  # 普通 ZIP，跳过分析

    # ELF 检测
    if data[:4] == ELF_MAGIC:
        return "elf"

    # PE（Windows .dll/.exe）与 Mach-O：③ 的目标物之一，必须能认出来并做指纹归属
    if data[:2] == PE_MAGIC:
        return "pe"
    if data[:4] in MACHO_MAGICS:
        return "macho"

    # 固件魔数检测
    firmware_magics = {
        "squashfs": [b"hsqs", b"sqsh"],
        "ubifs": [b"UBI#"],
        "cpio": [b"070701", b"070702"],
        "gzip": [b"\x1f\x8b"],
        "lzma": [b"\x5d\x00"],
    }
    for fmt, magics in firmware_magics.items():
        for magic in magics:
            if data[: len(magic)] == magic:
                return "firmware"

    return "unknown"


# ── 二进制成分归属（L1 指纹） ────────────────
#
# 口径与红线见 core/analysis/binary_fingerprint.py：
# 报告里必须同时给"未识别比例"和 notice；"没有可查的"（ratio=None）与"查了没查到"必须分开。

_INDEX_CACHE: dict[str, Any] = {}


def _fingerprint_db_path() -> Path:
    """指纹库路径：`OPENSCA_BINARY_FINGERPRINT_DB` 可指向 libpack 提供的全量库。"""
    override = os.environ.get("OPENSCA_BINARY_FINGERPRINT_DB", "").strip()
    return Path(override) if override else default_index_path()


def _load_index() -> BinaryFingerprintIndex | None:
    """按 mtime 缓存加载（数据文件可能被 libpack 原子替换）。"""
    path = _fingerprint_db_path()
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0
    if _INDEX_CACHE.get("key") != (str(path), mtime):
        _INDEX_CACHE["index"] = BinaryFingerprintIndex.load_if_available(path)
        _INDEX_CACHE["key"] = (str(path), mtime)
    return _INDEX_CACHE["index"]


def _collect_file_refs(path: Path, file_type: str) -> list[FileRef] | None:
    """把制品拆成可归属的文件清单；拆不了（固件/镜像）返回 None。"""
    if file_type in ("jar", "war", "zip"):
        with zipfile.ZipFile(path) as archive:
            refs: list[FileRef] = []
            for info in archive.infolist():
                if info.is_dir():
                    continue
                content = archive.read(info)
                # 无扩展名的可执行文件（如 jar 内的原生工具）靠内容魔数判定
                refs.append(
                    FileRef(
                        path=info.filename,
                        sha256=sha256_bytes(content),
                        is_binary=True if has_binary_magic(content) else None,
                    )
                )
            return refs
    if file_type in ("elf", "pe", "macho"):
        # 上传的本身就是二进制：直接对整文件取指纹
        return [FileRef(path=path.name, sha256=sha256_bytes(path.read_bytes()), is_binary=True)]
    return None


def _attribute(path: Path, file_type: str) -> dict[str, Any] | None:
    """做一次归属；不支持的容器返回 None（由调用方给可读说明）。"""
    refs = _collect_file_refs(path, file_type)
    if refs is None:
        return None
    try:
        return attribute_files(refs, _load_index()).to_dict()
    except (zipfile.BadZipFile, OSError) as exc:
        logger.warning("二进制归属失败: %s", exc)
        return None


@router.post("/upload")
async def upload_binary(
    file: UploadFile = File(...),
    project_id: str = "",
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """上传二进制制品进行分析。

    自动检测文件类型（JAR/WAR/固件/ELF）并路由到对应的分析引擎。

    Args:
        file: 上传的二进制文件
        project_id: 关联的项目 ID（可选）

    Returns:
        {
            "binary_id": "bin_...",
            "filename": "...",
            "file_type": "jar|war|firmware|elf|unknown",
            "project_id": "...",
            "analysis": { ... }
        }
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="未提供文件")

    # 读取文件内容（限制 500MB）
    MAX_SIZE = 500 * 1024 * 1024
    content = await file.read()
    if len(content) > MAX_SIZE:
        raise HTTPException(status_code=413, detail=f"文件过大，最大支持 {MAX_SIZE // 1024 // 1024}MB")

    # 检测文件类型
    file_type = _detect_file_type(content, file.filename)
    logger.info("二进制上传: %s -> 类型=%s (%d bytes)", file.filename, file_type, len(content))

    # 保存文件
    binary_id = f"bin_{uuid.uuid4().hex[:8]}"
    ext = Path(file.filename).suffix or ".bin"
    save_path = BINARY_DIR / f"{binary_id}{ext}"
    try:
        save_path.write_bytes(content)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"文件保存失败: {e}") from e

    # 根据类型选择分析引擎
    result = {"type": file_type, "size": len(content), "binary_id": binary_id}

    if file_type in ("jar", "war", "firmware", "elf"):
        try:
            engine = FirmwareAnalysisEngine()
            analysis = engine.analyze(str(save_path))
            engine.cleanup()
            result["analysis"] = analysis
            result["components_count"] = len(analysis.get("components", []))
            # 额外运行 OSV-Scanner 二进制扫描（如果可用）
            try:
                osv = OSVScannerEngine()
                if osv.is_available():
                    osv_findings = osv.scan_binary(str(save_path))
                    if osv_findings:
                        result["vulnerabilities"] = osv_findings
                        result["vuln_count"] = len(osv_findings)
                        logger.info(f"OSV-Scanner 二进制扫描完成: {len(osv_findings)} 个漏洞")
            except Exception as e:
                logger.debug("OSV-Scanner 二进制扫描不可用: %s", e)
        except Exception as e:
            logger.error("二进制分析失败: %s", e)
            result["analysis"] = {"error": str(e)}
            result["components_count"] = 0
    elif file_type in ("pe", "macho", "zip"):
        # PE/Mach-O 是 ③ 的目标物：没有固件引擎可跑，但仍要给出"属于哪个组件"的指纹归属；
        # zip 同理（解不出组件时至少把可指纹文件逐个交代清楚）
        result["analysis"] = {"note": f"{file_type} 不支持现有分析引擎，仅做指纹归属"}
        result["components_count"] = 0
    else:
        result["analysis"] = {"error": f"不支持的文件类型: {file_type}"}
        result["components_count"] = 0

    # 二进制成分归属（L1 指纹）：口径与红线见 core/analysis/binary_fingerprint.py。
    # 注意 attribution 里必须同时有 unrecognizedRatio 与 notice——"没有可查的"(None)
    # 与"查了没查到"(0.0~1.0) 是两件事，前端/报告不得只展示命中项。
    if file_type in ("jar", "war", "elf", "pe", "macho", "zip"):
        attribution = _attribute(save_path, file_type)
        if attribution is not None:
            result["attribution"] = attribution
        else:
            result["attribution"] = {
                "noFingerprintAvailable": True,
                "unrecognizedRatio": None,
                "notice": f"{file_type} 制品暂时无法拆出可指纹文件（归属未执行，不代表没有二进制成分）",
            }
    elif file_type == "firmware":
        result["attribution"] = {
            "noFingerprintAvailable": True,
            "unrecognizedRatio": None,
            "notice": "固件/镜像容器（squashfs/UBI/cpio 等）需先解包才能做 L1 指纹归属，本次未执行",
        }

    if project_id:
        result["project_id"] = project_id

    return result


@router.get("/info/{binary_id}")
def get_binary_info(
    binary_id: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """获取已上传二进制制品的信息。"""
    files = list(BINARY_DIR.glob(f"{binary_id}*"))
    if not files:
        raise HTTPException(status_code=404, detail=f"二进制文件不存在: {binary_id}")

    f = files[0]
    return {
        "binary_id": binary_id,
        "filename": f.name,
        "size": f.stat().st_size,
        "path": str(f),
    }