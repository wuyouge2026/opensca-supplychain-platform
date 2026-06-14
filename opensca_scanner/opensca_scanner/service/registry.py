"""私有仓库扫描路由。"""

import logging
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from opensca_scanner.core.engines.private_registry import (
    create_registry_client,
    get_registry_state,
    scan_registry,
)
from opensca_scanner.service.auth import get_current_user, is_auth_required

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/registries", tags=["私有仓库扫描"])

# 内存存储：注册的仓库配置
_registry_configs: dict[str, dict[str, Any]] = {}
_registry_scan_history: dict[str, list[dict[str, Any]]] = {}


class RegistryConfig(BaseModel):
    """仓库配置模型。"""
    name: str
    registry_type: str  # "nexus" | "artifactory"
    url: str
    username: str = ""
    password: str = ""
    token: str = ""
    repository: str = ""  # 可选，指定仓库名
    enabled: bool = True
    scan_interval_hours: int = 24


# ── 连接测试 ─────────────────────────────────


@router.post("/test-connection")
def test_registry_connection(
    config: RegistryConfig,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """测试私有仓库连接。"""
    try:
        client = create_registry_client(
            config.registry_type,
            config.url,
            config.username,
            config.password,
            config.token,
        )
        ok = client.test_connection()
        return {"status": "ok" if ok else "failed", "registry_type": config.registry_type, "url": config.url}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        return {"status": "error", "message": str(e)}


# ── 仓库配置管理 ─────────────────────────────


@router.get("/configs")
def list_registry_configs(
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> list[dict[str, Any]]:
    """获取所有仓库配置。"""
    return [
        {k: v for k, v in cfg.items() if k not in ("password", "token")}
        for cfg in _registry_configs.values()
    ]


@router.post("/configs")
def upsert_registry_config(
    config: RegistryConfig,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """创建或更新仓库配置。"""
    cfg_id = config.name.lower().replace(" ", "-")
    _registry_configs[cfg_id] = {
        "id": cfg_id,
        "name": config.name,
        "registry_type": config.registry_type,
        "url": config.url,
        "username": config.username,
        "password": config.password,
        "token": config.token,
        "repository": config.repository,
        "enabled": config.enabled,
        "scan_interval_hours": config.scan_interval_hours,
        "created_at": datetime.now().isoformat(),
    }
    return {"status": "ok", "config_id": cfg_id}


@router.delete("/configs/{config_id}")
def delete_registry_config(
    config_id: str,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> dict[str, str]:
    """删除仓库配置。"""
    _registry_configs.pop(config_id, None)
    return {"status": "ok"}


# ── 扫描执行 ─────────────────────────────────


@router.post("/{config_id}/scan")
def execute_registry_scan(
    config_id: str,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """对指定仓库配置执行扫描。"""
    config = _registry_configs.get(config_id)
    if not config:
        raise HTTPException(status_code=404, detail=f"仓库配置不存在: {config_id}")

    if not config.get("enabled"):
        raise HTTPException(status_code=400, detail="仓库配置已禁用")

    try:
        result = scan_registry(
            registry_type=config["registry_type"],
            url=config["url"],
            username=config.get("username", ""),
            password=config.get("password", ""),
            token=config.get("token", ""),
            repository=config.get("repository", ""),
            registry_id=config_id,
        )

        # 记录扫描历史
        scan_id = uuid.uuid4().hex[:8]
        history_entry = {
            "scan_id": scan_id,
            "config_id": config_id,
            "scanned_at": result["scanned_at"],
            "components_found": result["components_found"],
            "new_components": result["new_components"],
            "status": "completed",
        }
        if config_id not in _registry_scan_history:
            _registry_scan_history[config_id] = []
        _registry_scan_history[config_id].append(history_entry)

        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error("仓库扫描失败: %s", e)
        raise HTTPException(status_code=500, detail=f"扫描失败: {e}") from e


@router.get("/{config_id}/history")
def get_registry_scan_history(
    config_id: str,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> list[dict[str, Any]]:
    """获取仓库扫描历史。"""
    return _registry_scan_history.get(config_id, [])


@router.get("/{config_id}/state")
def get_registry_state_endpoint(
    config_id: str,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """获取仓库扫描状态（已扫描组件数等）。"""
    state = get_registry_state(config_id)
    return {
        "config_id": config_id,
        "last_scan_time": state.get("last_scan_time"),
        "total_scanned": state.get("total_scanned", 0),
    }


# ── Celery 需要的外部访问 ────────────────────


def get_registry_configs_for_celery() -> list[dict[str, Any]]:
    """获取所有启用的仓库配置（供 Celery 定时任务使用）。"""
    return [
        cfg for cfg in _registry_configs.values()
        if cfg.get("enabled", True)
    ]
