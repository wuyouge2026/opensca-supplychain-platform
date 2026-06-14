"""二进制制品分析路由。

支持自动检测上传文件的类型（JAR/WAR/固件/Docker 镜像），
路由到对应的分析引擎。
"""

import logging
import os
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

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

JAR_INDICATORS = [
    b"META-INF/MANIFEST.MF",
    b"META-INF/maven/",
]


def _detect_file_type(data: bytes, filename: str) -> str:
    """通过魔数和文件名检测文件类型。

    Returns:
        "jar", "war", "zip", "firmware", "elf", "unknown"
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
    else:
        result["analysis"] = {"error": f"不支持的文件类型: {file_type}"}
        result["components_count"] = 0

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
