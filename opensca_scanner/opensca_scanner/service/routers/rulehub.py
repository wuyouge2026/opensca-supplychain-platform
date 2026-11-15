"""RuleHub 规则库/特征库中心对接路由（平台侧）。

- GET  /api/v1/rulehub/status  — RuleHub 服务端各通道版本 vs 本地已应用版本
- POST /api/v1/rulehub/update  — 手动触发一次更新（同步执行，需要登录）

这些接口读取的环境变量见 ``service.rulehub_tasks`` 模块文档。
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from opensca_scanner.service.auth import is_admin, is_auth_required, require_auth
from opensca_scanner.service.rulehub_tasks import (
    get_rulehub_status,
    get_update_state,
    rulehub_enabled,
    trigger_rulehub_update_async,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/rulehub", tags=["规则库中心"])


def _auth() -> Any:
    return require_auth if is_auth_required() else lambda: None


@router.get("/status")
def rulehub_status(
    user: dict[str, Any] | None = Depends(_auth()),
) -> dict[str, Any]:
    """规则库/特征库中心状态：各通道远端最新版本与本地应用版本对比 + 更新任务状态。"""
    status = get_rulehub_status()
    status["takeoverSchedule"] = rulehub_enabled()
    status["updateState"] = get_update_state()
    return status


@router.post("/update")
def rulehub_update(
    user: dict[str, Any] | None = Depends(_auth()),
    channels: str = "",
    force: bool = False,
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """手动触发一次规则/特征更新（异步执行，立即返回；状态轮询 /rulehub/status）。

    Args:
        channels: Query 或 JSON body（{"channels": ["platform"]} 或逗号分隔串）；
                  缺省更新全部有版本的通道
        force: 本地版本一致也重新应用（Query 或 body.force）
        body: JSON 请求体（spring-api 转发用 JSON 形式）
    """
    if is_auth_required() and (not user or not is_admin(user)):
        raise HTTPException(status_code=403, detail="该操作需要管理员权限")
    chans: list[str] | None = None
    if body:
        raw = body.get("channels")
        if isinstance(raw, list):
            chans = [str(c).strip() for c in raw if str(c).strip()]
        elif isinstance(raw, str) and raw.strip():
            chans = [c.strip() for c in raw.split(",") if c.strip()]
        force = force or bool(body.get("force"))
    if not chans and channels:
        chans = [c.strip() for c in channels.split(",") if c.strip()]
    result = trigger_rulehub_update_async(channels=chans, force=force)
    if result is None:
        raise HTTPException(status_code=409, detail="已有更新任务在运行，请稍候")
    return result
