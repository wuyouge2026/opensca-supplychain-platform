"""Webhook 接收端点路由。

支持 GitLab / GitHub 自动触发扫描。
"""

import logging
import os
import tempfile
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from opensca_scanner.core.analysis.webhook_handler import (
    clone_repo,
    extract_repo_path,
    parse_payload,
)
from opensca_scanner.core.scan_guard import (
    UnsafeInputError,
    assert_safe_outbound_url,
    select_verified_webhook_config,
)
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/webhooks", tags=["Webhook 自动扫描"])

# Webhook 配置（可在环境变量或配置文件中设置）
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
SCAN_WORK_DIR = os.getenv("SCAN_WORK_DIR", tempfile.gettempdir())
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_WEBHOOK_SCANS", "5"))

# Webhook 配置：写透到持久化存储（FileStorage 落 JSON 文件 / PostgresStorage 落 configs 表）。
# 此前是纯内存 dict —— 应用重启/多副本部署下配置直接消失，现场表现为“配了 webhook，重启后又没了”，
# 而验签是 fail-closed，于是 CI 事件静默 401。
WEBHOOK_CONFIG_KEY = "webhooks.configs"
_webhook_configs: dict[str, dict[str, Any]] = {}
_configs_loaded = False

# 活跃 Webhook 触发扫描数
_active_webhook_scans: int = 0


class WebhookConfig(BaseModel):
    """Webhook 配置模型。"""
    name: str
    provider: str  # "gitlab" | "github"
    repo_url: str
    secret: str = ""
    enabled: bool = True
    auto_scan: bool = True
    branch_filter: str = ""  # 为空时所有分支都触发
    scan_formats: list[str] = ["json", "html"]


def _get_storage():
    from opensca_scanner.service.db import create_storage
    return create_storage()


def _ensure_configs_loaded() -> None:
    """首次访问时从持久化存储加载配置（重启/多副本下不丢）。

    读失败按空表继续并告警：配置读不出来不应该让 webhook 端点整体 5xx——
    验签本身是 fail-closed，空表下的表现是 401，已足够安全且可诊断。
    """
    global _configs_loaded
    if _configs_loaded:
        return
    _configs_loaded = True
    try:
        payload = _get_storage().get_config(WEBHOOK_CONFIG_KEY) or {}
    except Exception as exc:  # noqa: BLE001 - 存储不可用不应阻断端点
        logger.warning("读取 Webhook 配置失败（按空表继续）: %s", exc)
        return
    configs = payload.get("configs") if isinstance(payload, dict) else None
    if isinstance(configs, dict):
        _webhook_configs.update(
            {str(key): dict(value) for key, value in configs.items() if isinstance(value, dict)}
        )
        logger.info("已从持久化存储加载 Webhook 配置 %d 条", len(_webhook_configs))


def _persist_configs() -> None:
    """写回持久化存储。

    失败只告警不回滚：改动已在当前进程生效，回滚反而会让用户以为“保存失败”，
    真实情况是“本次生效但重启会丢”——如实写在日志里比静默丢更可诊断。
    注意：secret 必须落库（验签要用），因此存储文件/表的读取权限必须收紧。
    """
    try:
        _get_storage().set_config(WEBHOOK_CONFIG_KEY, {"configs": dict(_webhook_configs)})
    except Exception as exc:  # noqa: BLE001
        logger.warning("保存 Webhook 配置失败（本次生效，但重启后会丢）: %s", exc)


@router.post("/gitlab")
async def handle_gitlab_webhook(
    request: Request,
) -> dict[str, Any]:
    """接收 GitLab Webhook 事件（必须通过密钥验签）。"""
    body = await request.body()
    return await _handle_webhook("gitlab", body, dict(request.headers))


@router.post("/github")
async def handle_github_webhook(
    request: Request,
) -> dict[str, Any]:
    """接收 GitHub Webhook 事件（必须通过签名验签）。"""
    body = await request.body()
    return await _handle_webhook("github", body, dict(request.headers))


async def _handle_webhook(
    provider: str,
    body: bytes,
    headers: dict[str, str],
) -> dict[str, Any]:
    """Webhook 统一入口：先验签（fail-closed），再触发扫描。

    Raises:
        HTTPException: 401 —— 未登记含密钥的配置或签名不匹配；403 —— 配置已禁用。
    """
    _ensure_configs_loaded()
    config, payload = select_verified_webhook_config(
        list(_webhook_configs.values()), provider, body, headers, parse_payload
    )
    if config is None or payload is None:
        raise HTTPException(status_code=401, detail="Webhook 签名校验失败或未配置密钥")
    if not config.get("enabled", True):
        raise HTTPException(status_code=403, detail="Webhook 已禁用")
    return await _process_webhook_payload(payload, config)


async def _process_webhook_payload(
    payload: dict[str, Any],
    config: dict[str, Any] | None,
) -> dict[str, Any]:
    """处理已验证的 Webhook payload。"""
    repo_url = payload.get("repo_url", "")
    branch = payload.get("branch", "")
    event = payload.get("event", "push")

    if not repo_url:
        return {"status": "skipped", "reason": "no_repo_url"}

    # 仓库地址来自 Webhook 载荷，必须先做 SSRF 护栏（只允许公网 http(s)）
    try:
        assert_safe_outbound_url(repo_url, purpose="Webhook 仓库地址")
    except UnsafeInputError as exc:
        return {"status": "rejected", "reason": str(exc)}

    # 分支过滤
    if config:
        branch_filter = config.get("branch_filter", "")
        if branch_filter and branch and branch != branch_filter:
            return {
                "status": "skipped",
                "reason": f"分支 {branch} 不匹配过滤器 {branch_filter}",
            }

    # 检查并发限制
    global _active_webhook_scans
    if _active_webhook_scans >= MAX_CONCURRENT_SCANS:
        return {"status": "queued", "reason": "并发扫描数已达上限，任务排队中"}

    # 创建扫描任务
    _active_webhook_scans += 1
    try:
        repo_path = extract_repo_path(repo_url)
        scan_id = uuid.uuid4().hex[:12]

        # 创建临时目录 clone 代码
        clone_dir = os.path.join(SCAN_WORK_DIR, f"webhook_scan_{scan_id}")
        os.makedirs(clone_dir, exist_ok=True)

        clone_ok = clone_repo(repo_url, branch or "main", clone_dir)
        if not clone_ok:
            # 计数统一由 finally 释放：此处再减一次会把计数打成负数，后续并发上限永久失效
            return {"status": "error", "reason": "git clone 失败，请检查仓库 URL 和权限"}

        # 创建扫描记录
        storage = _get_storage()
        now = datetime.now().isoformat()
        formats = (config or {}).get("scan_formats", ["json", "html"])
        # 字段名必须与 schemas.ScanRequest 一致（enable_malicious，无 enable_dast）
        scan_options = {
            "enable_cn_vuln": True,
            "enable_malicious": True,
            "enable_source_risk": True,
            "enable_version_policy": True,
            "enable_license_check": True,
        }

        scan_record = {
            "scan_id": scan_id,
            "project_id": repo_path or scan_id,
            "project_name": payload.get("project_name", "") or repo_path or "webhook-scan",
            "project_path": clone_dir,
            "status": "pending",
            "tenant_id": "",
            "workspace_id": "",
            "created_at": now,
            "queued_at": now,
            "request_data": {**scan_options, "formats": formats},
            "source": "webhook",
            "webhook_info": {
                "provider": payload.get("provider", ""),
                "event": event,
                "repo_url": repo_url,
                "branch": branch,
                "commit_id": payload.get("commit_id", ""),
                "commit_message": payload.get("commit_message", ""),
            },
        }
        storage.set(scan_id, scan_record)

        # 提交扫描到队列
        from opensca_scanner.service.fastapi_app import _enqueue_scan
        from opensca_scanner.service.schemas import ScanRequest
        req = ScanRequest(project_path=clone_dir, formats=formats, **scan_options)
        _enqueue_scan(scan_id, req)

        return {
            "status": "accepted",
            "scan_id": scan_id,
            "project": repo_path,
            "branch": branch,
            "event": event,
        }
    finally:
        _active_webhook_scans -= 1


def _masked(config: dict[str, Any]) -> dict[str, Any]:
    """对外返回配置时屏蔽密钥，避免接口回显 Webhook secret。"""
    masked = dict(config)
    if masked.get("secret"):
        masked["secret"] = "***"  # noqa: S105 - 掩码串（屏蔽回显），不是硬编码口令
    return masked


# ── Webhook 配置管理端点 ──────────────────────


@router.get("/configs")
def list_webhook_configs(
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> list[dict[str, Any]]:
    """获取 Webhook 配置列表（密钥已屏蔽）。"""
    _ensure_configs_loaded()
    return [_masked(cfg) for cfg in _webhook_configs.values()]


@router.post("/configs")
def upsert_webhook_config(
    config: WebhookConfig,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """创建或更新 Webhook 配置（写透到持久化存储）。"""
    _ensure_configs_loaded()
    cfg_id = config.name.lower().replace(" ", "-")
    _webhook_configs[cfg_id] = {
        "id": cfg_id,
        "name": config.name,
        "provider": config.provider,
        "repo_url": config.repo_url,
        "secret": config.secret,
        "enabled": config.enabled,
        "auto_scan": config.auto_scan,
        "branch_filter": config.branch_filter,
        "scan_formats": config.scan_formats,
    }
    _persist_configs()
    return {"status": "ok", "config": _masked(_webhook_configs[cfg_id])}


@router.delete("/configs/{config_id}")
def delete_webhook_config(
    config_id: str,
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, str]:
    """删除 Webhook 配置（同步持久化存储）。"""
    _ensure_configs_loaded()
    if config_id in _webhook_configs:
        del _webhook_configs[config_id]
        _persist_configs()
    return {"status": "ok"}
