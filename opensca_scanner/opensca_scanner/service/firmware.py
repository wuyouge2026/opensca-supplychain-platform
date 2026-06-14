"""固件分析相关路由。"""

import logging
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from opensca_scanner.core.engines.firmware_engine import FirmwareAnalysisEngine
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/projects", tags=["固件分析"])

# 固件存储目录
FIRMWARE_DIR = Path("data/firmware")
FIRMWARE_DIR.mkdir(parents=True, exist_ok=True)


@router.post("/{project_id}/firmware/upload")
async def upload_firmware(
    project_id: str,
    file: UploadFile = File(...),
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """上传固件文件进行分析。

    流程:
        1. 保存固件到本地存储
        2. 启动异步分析任务
        3. 返回任务 ID
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="未提供固件文件")

    # 保存固件文件
    firmware_id = f"fw_{uuid.uuid4().hex[:8]}"
    ext = Path(file.filename).suffix or ".bin"
    save_path = FIRMWARE_DIR / f"{firmware_id}{ext}"

    try:
        content = await file.read()
        save_path.write_bytes(content)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"固件保存失败: {e}") from e

    # 启动分析（同步模式，后续可改为 Celery 异步）
    try:
        engine = FirmwareAnalysisEngine()
        result = engine.analyze(str(save_path))
        engine.cleanup()
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except Exception as e:
        logger.error("固件分析失败: %s", e)
        raise HTTPException(status_code=500, detail=f"固件分析失败: {e}") from e

    return {
        "firmware_id": firmware_id,
        "filename": file.filename,
        "project_id": project_id,
        "analysis": result,
    }


@router.get("/{project_id}/firmware/status/{firmware_id}")
def get_firmware_status(
    project_id: str,
    firmware_id: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, str]:
    """获取固件分析状态。"""
    firmware_files = list(FIRMWARE_DIR.glob(f"{firmware_id}*"))
    if not firmware_files:
        raise HTTPException(status_code=404, detail=f"固件不存在: {firmware_id}")

    return {
        "firmware_id": firmware_id,
        "project_id": project_id,
        "status": "completed" if any(f.stat().st_size > 0 for f in firmware_files) else "processing",
        "file": firmware_files[0].name,
    }
