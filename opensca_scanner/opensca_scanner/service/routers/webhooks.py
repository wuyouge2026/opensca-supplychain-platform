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
from opensca_scanner.service.auth import get_current_user, is_auth_required

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/webhooks", tags=["Webhook 自动扫描"])

# Webhook 配置（可在环境变量或配置文件中设置）
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
SCAN_WORK_DIR = os.getenv("SCAN_WORK_DIR", tempfile.gettempdir())
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_WEBHOOK_SCANS", "5"))

# 内存存储：Webhook 配置列表
_webhook_configs: dict[str, dict[str, Any]] = {}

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


@router.post("/gitlab")
async def handle_gitlab_webhook(
    request: Request,
) -> dict[str, Any]:
    """接收 GitLab Webhook 事件。"""
    body = await request.body()
    headers = dict(request.headers)

    # 查找匹配的配置
    config = _find_matching_config("gitlab", headers.get("x-gitlab-token", ""))
    if config and not config.get("enabled", True):
        return {"status": "ignored", "reason": "webhook_disabled"}

    payload = parse_payload("gitlab", body, headers, config.get("secret", "") if config else None)
    if not payload:
        raise HTTPException(status_code=400, detail="Webhook payload 解析或验证失败")

    return await _process_webhook_payload(payload, config)


@router.post("/github")
async def handle_github_webhook(
    request: Request,
) -> dict[str, Any]:
    """接收 GitHub Webhook 事件。"""
    body = await request.body()
    headers = dict(request.headers)

    signature = headers.get("x-hub-signature-256", "")
    config = _find_matching_config("github", signature)
    if config and not config.get("enabled", True):
        return {"status": "ignored", "reason": "webhook_disabled"}

    payload = parse_payload(
        "github", body, headers,
        config.get("secret", "") if config else None,
    )
    if not payload:
        raise HTTPException(status_code=400, detail="Webhook payload 解析或验证失败")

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
            _active_webhook_scans -= 1
            return {"status": "error", "reason": "git clone 失败，请检查仓库 URL 和权限"}

        # 创建扫描记录
        storage = _get_storage()
        now = datetime.now().isoformat()
        formats = (config or {}).get("scan_formats", ["json", "html"])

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
            "request_data": {
                "enable_cn_vuln": True,
                "enable_malicious_check": True,
                "enable_source_risk": True,
                "enable_version_policy": True,
                "enable_license_check": True,
                "enable_dast": False,
                "formats": formats,
            },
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
        req = ScanRequest(project_path=clone_dir, output_formats=formats)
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


def _find_matching_config(
    provider: str,
    token: str,
) -> dict[str, Any] | None:
    """查找匹配的 Webhook 配置。"""
    # 优先按 token/secret 匹配
    for cfg in _webhook_configs.values():
        if cfg.get("provider", "").lower() == provider.lower():
            if token and cfg.get("secret") and token == cfg["secret"]:
                return cfg

    # 返回第一个匹配 provider 的配置
    for cfg in _webhook_configs.values():
        if cfg.get("provider", "").lower() == provider.lower():
            return cfg

    return None


# ── Webhook 配置管理端点 ──────────────────────


@router.get("/configs")
def list_webhook_configs(
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> list[dict[str, Any]]:
    """获取 Webhook 配置列表。"""
    return list(_webhook_configs.values())


@router.post("/configs")
def upsert_webhook_config(
    config: WebhookConfig,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """创建或更新 Webhook 配置。"""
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
    return {"status": "ok", "config": _webhook_configs[cfg_id]}


@router.delete("/configs/{config_id}")
def delete_webhook_config(
    config_id: str,
    user: dict[str, Any] | None = Depends(get_current_user if is_auth_required() else lambda: None),
) -> dict[str, str]:
    """删除 Webhook 配置。"""
    if config_id in _webhook_configs:
        del _webhook_configs[config_id]
    return {"status": "ok"}
