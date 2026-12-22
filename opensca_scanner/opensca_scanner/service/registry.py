"""私有仓库扫描路由。"""

import contextlib
import json
import logging
import os
import tempfile
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from opensca_scanner.core.engines.private_registry import (
    create_registry_client,
    get_registry_state,
    scan_registry,
)
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/registries", tags=["私有仓库扫描"])

# Phase 3o：配置持久化到与 Go 共享的 JSON 文件（默认 $DATA_DIR/registry_configs.json，
# 或 OPENSCA_REGISTRY_CONFIGS_FILE），不再放进程内存，避免多进程/重启丢失。
_registry_configs_lock = threading.RLock()
_registry_scan_history: dict[str, list[dict[str, Any]]] = {}


@contextlib.contextmanager
def _registry_file_lock(path: Path, timeout: float = 3.0):
    """跨进程目录锁（与 Go registrycfg 的 `<file>.lock` 约定一致）。"""
    lock_dir = Path(str(path) + ".lock")
    deadline = time.time() + timeout
    while True:
        try:
            os.mkdir(lock_dir)
            break
        except FileExistsError:
            try:
                if time.time() - lock_dir.stat().st_mtime > 15:
                    os.rmdir(lock_dir)
                    continue
            except OSError:
                pass
            if time.time() > deadline:
                raise RuntimeError("获取私有仓库配置写锁超时")
            time.sleep(0.02)
    try:
        yield
    finally:
        try:
            os.rmdir(lock_dir)
        except OSError:
            pass


def _registry_configs_path() -> Path:
    explicit = (os.getenv("OPENSCA_REGISTRY_CONFIGS_FILE") or "").strip()
    if explicit:
        return Path(explicit)
    data_dir = (os.getenv("DATA_DIR") or "/app/data").strip() or "/app/data"
    return Path(data_dir) / "registry_configs.json"


def _load_registry_configs() -> dict[str, dict[str, Any]]:
    path = _registry_configs_path()
    with _registry_configs_lock:
        if not path.exists():
            return {}
        try:
            raw = path.read_text(encoding="utf-8").strip()
            if not raw:
                return {}
            payload = json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"解析私有仓库配置文件失败: {exc}") from exc
        configs = payload.get("configs") if isinstance(payload, dict) else None
        if not isinstance(configs, dict):
            return {}
        return {str(k): v for k, v in configs.items() if isinstance(v, dict)}


def _save_registry_configs(configs: dict[str, dict[str, Any]]) -> None:
    path = _registry_configs_path()
    with _registry_configs_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "configs": configs}
        tmp_name = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(path.parent),
                prefix=".registry_configs-",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_name = fh.name
                os.chmod(tmp_name, 0o600)
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp_name, path)
            os.chmod(path, 0o600)
        finally:
            if tmp_name and os.path.exists(tmp_name):
                try:
                    os.remove(tmp_name)
                except OSError:
                    pass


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
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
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
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> list[dict[str, Any]]:
    """获取所有仓库配置（脱敏）。"""
    configs = _load_registry_configs()
    return [
        {k: v for k, v in cfg.items() if k not in ("password", "token")}
        for _, cfg in sorted(configs.items())
    ]


@router.post("/configs")
def upsert_registry_config(
    config: RegistryConfig,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """创建或更新仓库配置（持久化到共享 JSON）。"""
    cfg_id = config.name.lower().replace(" ", "-")
    with _registry_configs_lock, _registry_file_lock(_registry_configs_path()):
        configs = _load_registry_configs()
        existing = configs.get(cfg_id) or {}
        now = datetime.now().isoformat()
        configs[cfg_id] = {
            "id": cfg_id,
            "name": config.name,
            "registry_type": config.registry_type,
            "url": config.url,
            "username": config.username,
            "password": config.password or existing.get("password", ""),
            "token": config.token or existing.get("token", ""),
            "repository": config.repository,
            "enabled": config.enabled,
            "scan_interval_hours": config.scan_interval_hours,
            "created_at": existing.get("created_at") or now,
            "updated_at": now,
        }
        _save_registry_configs(configs)
    return {"status": "ok", "config_id": cfg_id}


@router.delete("/configs/{config_id}")
def delete_registry_config(
    config_id: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, str]:
    """删除仓库配置。"""
    with _registry_configs_lock, _registry_file_lock(_registry_configs_path()):
        configs = _load_registry_configs()
        configs.pop(config_id, None)
        _save_registry_configs(configs)
    return {"status": "ok"}


# ── 扫描执行 ─────────────────────────────────


@router.post("/{config_id}/scan")
def execute_registry_scan(
    config_id: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """对指定仓库配置执行扫描。"""
    config = _load_registry_configs().get(config_id)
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
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> list[dict[str, Any]]:
    """获取仓库扫描历史。"""
    return _registry_scan_history.get(config_id, [])


@router.get("/{config_id}/state")
def get_registry_state_endpoint(
    config_id: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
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
    """获取所有启用的仓库配置（供 Go/Celery 定时任务读取共享配置文件）。"""
    configs = _load_registry_configs()
    return [cfg for _, cfg in sorted(configs.items()) if cfg.get("enabled", True)]
