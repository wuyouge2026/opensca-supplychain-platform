"""加密算法合规检测路由。"""

import logging
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from opensca_scanner.core.engines.crypto_detector import (
    CryptoDetector,
    generate_crypto_compliance_report,
)
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/crypto", tags=["加密算法合规"])

detector = CryptoDetector()


@router.post("/scan/file")
def scan_file_for_crypto(
    file_path: str,
    language: str | None = None,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """扫描单个文件中的加密算法使用情况。"""
    path = Path(file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"文件不存在: {file_path}")

    if not path.is_file():
        raise HTTPException(status_code=400, detail="路径不是文件")

    findings = detector.scan_file(path, language)
    return generate_crypto_compliance_report(findings)


@router.post("/scan/directory")
def scan_directory_for_crypto(
    directory: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """扫描目录中所有代码文件的加密算法使用情况。"""
    path = Path(directory)
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"目录不存在: {directory}")

    if not path.is_dir():
        raise HTTPException(status_code=400, detail="路径不是目录")

    findings = detector.scan_directory(path)
    return generate_crypto_compliance_report(findings)


@router.post("/scan/code")
def scan_code_snippet(
    code: str,
    language: str = "python",
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """扫描代码片段中的加密算法使用情况。"""
    findings = detector.scan_content(code, language)
    return generate_crypto_compliance_report(findings)


@router.get("/rules")
def list_crypto_rules(
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> list[dict[str, Any]]:
    """获取所有加密算法检测规则列表。"""
    return [
        {
            "id": r.id,
            "name": r.name,
            "severity": r.severity,
            "languages": r.languages,
            "message": r.message,
            "recommendation": r.recommendation,
            "cwe_id": r.cwe_id,
        }
        for r in detector._rules
    ]
