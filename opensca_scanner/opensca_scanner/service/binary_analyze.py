"""二进制上传分析的共享入口（供 opensca-go 过渡期 binary_bridge.py 使用）。

复用 service/binary.py 的类型检测/指纹归属/L2 深度扫描实现，编排顺序与
POST /api/binary/upload 完全一致；后续 Go 侧完成算法移植后移除本模块。
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

from opensca_scanner.service import binary as binary_route

logger = logging.getLogger(__name__)


class BinaryUploadError(ValueError):
    """上传/分析输入错误（携带 HTTP 状态码）。"""

    def __init__(self, detail: str, status_code: int = 400) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


def analyze_binary_bytes(content: bytes, filename: str, project_id: str = "") -> dict[str, Any]:
    """对已读入的二进制内容做类型检测、保存与 L1/L2 分析。"""
    if not filename:
        raise BinaryUploadError("未提供文件", 400)
    max_size = 500 * 1024 * 1024
    if len(content) > max_size:
        raise BinaryUploadError(f"文件过大，最大支持 {max_size // 1024 // 1024}MB", 413)

    file_type = binary_route._detect_file_type(content, filename)
    logger.info("二进制上传: %s -> 类型=%s (%d bytes)", filename, file_type, len(content))

    binary_id = f"bin_{uuid.uuid4().hex[:8]}"
    ext = Path(filename).suffix or ".bin"
    save_path = binary_route.BINARY_DIR / f"{binary_id}{ext}"
    try:
        save_path.write_bytes(content)
    except Exception as exc:
        raise BinaryUploadError(f"文件保存失败: {exc}", 500) from exc

    result: dict[str, Any] = {"type": file_type, "size": len(content), "binary_id": binary_id}

    if file_type in ("jar", "war", "firmware", "elf"):
        try:
            engine = binary_route.FirmwareAnalysisEngine()
            analysis = engine.analyze(str(save_path))
            engine.cleanup()
            result["analysis"] = analysis
            result["components_count"] = len(analysis.get("components", []))
            try:
                osv = binary_route.OSVScannerEngine()
                if osv.is_available():
                    osv_findings = osv.scan_binary(str(save_path))
                    if osv_findings:
                        result["vulnerabilities"] = osv_findings
                        result["vuln_count"] = len(osv_findings)
                        logger.info("OSV-Scanner 二进制扫描完成: %d 个漏洞", len(osv_findings))
            except Exception as exc:  # noqa: BLE001
                logger.debug("OSV-Scanner 二进制扫描不可用: %s", exc)
        except Exception as exc:  # noqa: BLE001
            logger.error("二进制分析失败: %s", exc)
            result["analysis"] = {"error": str(exc)}
            result["components_count"] = 0
    elif file_type in ("pe", "macho", "zip"):
        result["analysis"] = {"note": f"{file_type} 不支持现有分析引擎，仅做指纹归属"}
        result["components_count"] = 0
    else:
        result["analysis"] = {"error": f"不支持的文件类型: {file_type}"}
        result["components_count"] = 0

    attribution = None
    if file_type in ("jar", "war", "elf", "pe", "macho", "zip"):
        attribution = binary_route._attribute(save_path, file_type)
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

    deep = binary_route._deep_scan_artifact(save_path, file_type, attribution)
    if deep is not None:
        result["deepScan"] = deep

    if project_id:
        result["project_id"] = project_id
    return result
