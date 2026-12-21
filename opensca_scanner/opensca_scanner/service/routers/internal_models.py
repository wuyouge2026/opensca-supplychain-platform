"""模型管理内部端点（服务间凭据保护，经 Java 前门的管理员接口访问）。

端点：
- 数据集：上传（multipart）/ 列表 / 详情
- 训练作业：提交 / 列表 / 详情
- 模型产物：列表 / 启用（改写全局 ai_model_path）

调用方（Java）已完成用户鉴权与管理员校验；本侧只认内部共享凭据与操作者声明，
与扫描服务其它内部端点保持同一信任模型。
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from opensca_scanner.service import model_admin
from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/models",
    tags=["internal-models"],
    dependencies=[Depends(require_internal_token)],
)


def _actor(x_actor: str = Header("", alias="X-OpenSCA-Actor")) -> str:
    return (x_actor or "").strip() or "unknown"


@router.post("/datasets")
async def upload_dataset(
    file: UploadFile = File(...),
    actor: str = Depends(_actor),
) -> dict[str, Any]:
    """上传并校验一个训练数据集（CSV/JSON/JSONL）。"""
    raw = await file.read()
    try:
        meta = model_admin.import_dataset(file.filename or "dataset.json", raw, actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return meta


@router.get("/datasets")
def list_datasets() -> list[dict[str, Any]]:
    """已导入的数据集列表。"""
    return model_admin.list_datasets()


@router.get("/datasets/{dataset_id}")
def get_dataset(dataset_id: str) -> dict[str, Any]:
    """数据集详情。"""
    try:
        return model_admin.get_dataset(dataset_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/training-jobs")
def submit_job(payload: dict[str, Any], actor: str = Depends(_actor)) -> dict[str, Any]:
    """提交微调作业（参数仅白名单键）。"""
    try:
        return model_admin.submit_training_job(
            dataset_id=str(payload.get("dataset_id", "")),
            params=payload.get("params") or {},
            actor=actor,
            base_model=str(payload.get("base_model", "")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/training-jobs")
def list_jobs() -> list[dict[str, Any]]:
    """训练作业列表（按 id 倒序）。"""
    return model_admin.list_jobs()


@router.get("/training-jobs/{job_id}")
def get_job(job_id: str) -> dict[str, Any]:
    """训练作业详情（含状态、进度与消息）。"""
    try:
        return model_admin.get_job(job_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/artifacts")
def list_artifacts() -> list[dict[str, Any]]:
    """已登记的模型产物列表（含指纹与指标）。"""
    return model_admin.list_artifacts()


@router.post("/artifacts/{version}/activate")
def activate_artifact(version: str, actor: str = Depends(_actor)) -> dict[str, Any]:
    """启用某个模型产物：把全局 `ai_model_path` 指向它（可切换回任一版本=回滚）。"""
    try:
        meta = model_admin.get_artifact(version)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    # 切流后（opensca-ai sidecar 设置 OPENSCA_SYSTEM_CONFIG_FILE）：写 Go 单一事实源
    # /app/data/system_config.json（与 Go /api/system/config 同源）；不再导入 fastapi_app。
    # 未设置时保持旧行为（复用应用自身配置单例，避免另建 storage 实例的缓存不一致）。
    from opensca_scanner.service.runtime_config import configured_path, update_system_config

    if configured_path():
        update_system_config({"ai_model_path": str(meta["path"])})
    else:
        from opensca_scanner.service.fastapi_app import (  # noqa: WPS433  延迟导入避免循环依赖
            _SYSTEM_CONFIG,
            _load_named_config,
            _save_named_config,
        )

        current = _load_named_config("system_config", _SYSTEM_CONFIG)
        current["ai_model_path"] = str(meta["path"])
        _save_named_config(
            "system_config",
            current,
            {"username": actor},
            "activate_model_artifact",
        )
    logger.info("已启用模型产物 %s -> %s（操作者 %s）", version, meta["path"], actor)
    return {"status": "ok", "ai_model_path": str(meta["path"]), "artifact": meta}

@router.post("/artifacts/{version}/export-onnx")
def export_onnx(
    version: str,
    quantize: str = Query("", description="传 int8 时额外做 INT8 动态量化并做一致性对比"),
    actor: str = Depends(_actor),
) -> dict[str, Any]:
    """把已登记产物导出为 ONNX（写入产物目录的 onnx/，并刷新指纹与元数据）。

    导出后可随产物一起交付/启用；文件与哈希会更新进产物元数据，便于追溯。
    """
    try:
        meta = model_admin.export_onnx_for_artifact(version, quantize=quantize)
    except ValueError as exc:
        detail = str(exc)
        status_code = 404 if "不存在" in detail else 400
        raise HTTPException(status_code=status_code, detail=detail) from exc
    logger.info("产物 %s 已导出 ONNX（操作者 %s）", version, actor)
    return {"status": "ok", "artifact": meta}


@router.get("/artifacts/{version}/onnx/zip")
def download_onnx_zip(
    version: str,
    quantize: str = Query("", description="传 int8 时按量化变体命名"),
    actor: str = Depends(_actor),
) -> FileResponse:
    """把已导出的 ONNX 目录打成 ZIP 回流（浏览器按**附件**下载）。

    为什么由服务端打包：ONNX 是一个目录（模型 + 可能的外部权重 + tokenizer），
    单文件下载会漏文件；打包后一次交付，文件名带变体（fp32/int8）便于区分。
    为什么限定“已导出”：本端点只负责**交付**，导出仍由 POST export-onnx 触发，
    职责不混，也让“导出失败”与“下载失败”能分开定位。
    """
    try:
        archive, filename = model_admin.onnx_zip(version, quantize=quantize)
    except ValueError as exc:
        detail = str(exc)
        status_code = 404 if "不存在" in detail else 400
        raise HTTPException(status_code=status_code, detail=detail) from exc
    logger.info("产物 %s 的 ONNX 包已生成回流（操作者 %s，%s）", version, actor, filename)
    return FileResponse(
        archive,
        media_type="application/zip",
        filename=filename,
        background=BackgroundTask(_remove_archive, archive),
    )


def _remove_archive(archive: Path) -> None:
    """回流结束后删掉临时目录：ONNX 包可能几百 MB，不能留着占盘。"""
    shutil.rmtree(archive.parent, ignore_errors=True)
