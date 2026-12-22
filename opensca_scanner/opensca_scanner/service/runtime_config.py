"""轻量系统配置读写（供 sidecar 与 LLM 网关使用）。

为什么需要：
  - 切流后 Go 主服务的 `OPENSCA_GO_CONFIG_FILE`（`/app/data/system_config.json`）是
    运行时系统配置的**单一事实源**（`/api/system/config` 由 Go 提供）；
    旧 Python `scan_results.json` 里的 `system_config` 仍保留切流前快照（可能
    `ai_enabled/llm_enabled=true`），若 AI sidecar 继续读旧存储，会出现
    「Go 已关闭全局 AI，但 AI sidecar 仍按旧配置调用 LLM」的配置分裂。
  - `llm_gateway` / `internal_models` 原先延迟导入 `fastapi_app` 的 `_load_named_config`，
    在只装了 AI/Copilot/DepReach 依赖的 opensca-ai 精简镜像中会把整套业务路由与
    扫描引擎依赖（docx / docxtpl / playwright / py7zr / scan_engine …）全部拖入。

启用条件：环境变量 `OPENSCA_SYSTEM_CONFIG_FILE` 非空时使用本模块读取该 JSON
（opensca-ai compose 设置为 `/app/data/system_config.json`）；未设置时调用方仍走
原有 Python storage 路径，保持旧 api/worker 行为不变。
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# 与 fastapi_app._SYSTEM_CONFIG 默认值保持一致（避免两份默认值漂移）。
DEFAULT_SYSTEM_CONFIG: dict[str, Any] = {
    "jwtExpiry": 24,
    "scanTimeout": 300,
    "auditEnabled": True,
    "autoSbom": True,
    "logLevel": "INFO",
    "maxConcurrentScans": 3,
    # 产品默认开启全局 AI/LLM；system_config.json 显式 false 时仍可关闭
    "ai_enabled": True,
    "llm_enabled": True,
    "llm_anonymize_paths": True,
}


def configured_path() -> str:
    """返回显式配置的系统配置文件路径（空 = 未启用本模块）。"""
    return (os.environ.get("OPENSCA_SYSTEM_CONFIG_FILE") or "").strip()


def load_system_config(path: str = "") -> dict[str, Any]:
    """读取系统配置（默认值 + JSON 文件覆盖）；文件缺失/损坏时返回默认值并告警。"""
    merged = dict(DEFAULT_SYSTEM_CONFIG)
    file_path = Path(path or configured_path() or "/app/data/system_config.json")
    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        logger.info("系统配置文件不存在，使用默认配置: %s", file_path)
        return merged
    except Exception as exc:  # noqa: BLE001
        logger.warning("读取系统配置失败（使用默认配置）%s: %s", file_path, exc)
        return merged
    if isinstance(raw, dict):
        merged.update(raw)
    return merged


def save_system_config(config: dict[str, Any], path: str = "") -> str:
    """原子写入系统配置 JSON（临时文件 + os.replace），返回实际路径。"""
    file_path = Path(path or configured_path() or "/app/data/system_config.json")
    file_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        mode = file_path.stat().st_mode & 0o777
    except OSError:
        mode = 0o600
    fd, tmp_name = tempfile.mkstemp(prefix=file_path.name + ".", suffix=".tmp", dir=str(file_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        # 系统配置含 llm_api_key 等凭据：统一收紧为 0600（不继承旧的 0644）
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, file_path)
        try:
            os.chmod(file_path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return str(file_path)


def update_system_config(patch: dict[str, Any], path: str = "") -> dict[str, Any]:
    """合并 patch 并原子写回；返回更新后的完整配置。"""
    current = load_system_config(path)
    current.update(patch)
    save_system_config(current, path)
    return current
