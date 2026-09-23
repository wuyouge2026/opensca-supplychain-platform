"""Webhook 自动触发扫描处理器。

支持 GitLab / GitHub 推送事件，自动 clone 代码并触发扫描。
"""

import hashlib
import hmac
import json
import logging
import re
import subprocess
from typing import Any

from opensca_scanner.core.scan_guard import UnsafeInputError, assert_safe_outbound_url

logger = logging.getLogger(__name__)

# GitLab / GitHub 仓库 URL 匹配模式
REPO_URL_PATTERNS = [
    re.compile(r"https?://[^/]+/(?P<path>[^/]+/[^/]+?)(?:\.git)?$"),
    re.compile(r"git@[^:]+:(?P<path>[^/]+/[^/]+?)(?:\.git)?$"),
    re.compile(r"ssh://git@[^/]+/(?P<path>[^/]+/[^/]+?)(?:\.git)?$"),
]


def parse_payload(
    provider: str,
    body: bytes,
    headers: dict[str, str],
    secret: str | None = None,
) -> dict[str, Any] | None:
    """解析并验证 Webhook 请求体。

    Args:
        provider: "gitlab" 或 "github"
        body: 原始请求体 bytes
        headers: 请求头
        secret: Webhook 密钥（用于签名验证）

    Returns:
        解析后的结构化 payload，验证失败返回 None
    """
    provider = provider.lower()

    # 签名验证
    if secret:
        if provider == "gitlab":
            sig = headers.get("x-gitlab-token", "")
            if sig != secret:
                logger.warning("GitLab Webhook token 验证失败")
                return None
        elif provider == "github":
            sig_header = headers.get("x-hub-signature-256", "")
            if not _verify_github_signature(body, sig_header, secret):
                logger.warning("GitHub Webhook 签名验证失败")
                return None

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        logger.warning("Webhook payload JSON 解析失败")
        return None

    if provider == "gitlab":
        return _parse_gitlab_payload(payload, headers)
    if provider == "github":
        return _parse_github_payload(payload, headers)
    logger.warning("不支持的 Webhook 提供商: %s", provider)
    return None


def _parse_gitlab_payload(
    payload: dict[str, Any], headers: dict[str, str]
) -> dict[str, Any] | None:
    """解析 GitLab Webhook payload。"""
    event = headers.get("x-gitlab-event", "push")

    if event == "Push Hook":
        repo_url = (
            payload.get("project", {}).get("git_http_url")
            or payload.get("project", {}).get("git_ssh_url")
            or ""
        )
        return {
            "provider": "gitlab",
            "event": event,
            "repo_url": repo_url,
            "branch": _normalize_ref(payload.get("ref", "")),
            "commit_id": _get_last_commit(payload),
            "commit_message": _get_commit_message(payload),
            "project_name": payload.get("project", {}).get("name", ""),
            "project_path": repo_url,
        }

    if event == "Merge Request Hook":
        mr = payload.get("object_attributes", {})
        source = mr.get("source", {})
        return {
            "provider": "gitlab",
            "event": event,
            "repo_url": source.get("git_http_url") or source.get("git_ssh_url", ""),
            "branch": mr.get("source_branch", ""),
            "commit_id": mr.get("last_commit", {}).get("id", ""),
            "commit_message": mr.get("title", ""),
            "project_name": source.get("name", ""),
            "project_path": source.get("path_with_namespace", ""),
            "mr_id": mr.get("iid"),
            "mr_title": mr.get("title", ""),
        }

    return None


def _parse_github_payload(
    payload: dict[str, Any], headers: dict[str, str]
) -> dict[str, Any] | None:
    """解析 GitHub Webhook payload。"""
    event = headers.get("x-github-event", "push")

    if event == "push":
        repo = payload.get("repository", {})
        repo_url = repo.get("clone_url") or repo.get("ssh_url", "")
        return {
            "provider": "github",
            "event": event,
            "repo_url": repo_url,
            "branch": _normalize_ref(payload.get("ref", "")),
            "commit_id": payload.get("head_commit", {}).get("id", ""),
            "commit_message": payload.get("head_commit", {}).get("message", ""),
            "project_name": repo.get("name", ""),
            "project_path": repo.get("full_name", ""),
        }

    if event == "pull_request":
        pr = payload.get("pull_request", {})
        head = pr.get("head", {})
        repo = head.get("repo", {})
        return {
            "provider": "github",
            "event": event,
            "repo_url": repo.get("clone_url") or repo.get("ssh_url", ""),
            "branch": head.get("ref", ""),
            "commit_id": head.get("sha", ""),
            "commit_message": pr.get("title", ""),
            "project_name": repo.get("name", ""),
            "project_path": repo.get("full_name", ""),
            "pr_id": pr.get("number"),
            "pr_title": pr.get("title", ""),
        }

    return None


def _verify_github_signature(body: bytes, sig_header: str, secret: str) -> bool:
    """验证 GitHub HMAC-SHA256 签名。"""
    if not sig_header or not sig_header.startswith("sha256="):
        return False
    expected = sig_header[len("sha256="):]
    computed = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, computed)


def _normalize_ref(ref: str) -> str:
    """从 ref 字符串中提取分支名。"""
    for prefix in ["refs/heads/", "refs/tags/"]:
        if ref.startswith(prefix):
            return ref[len(prefix):]
    return ref


def _get_last_commit(payload: dict[str, Any]) -> str:
    """获取 GitLab push event 中的最后一个 commit ID。"""
    commits = payload.get("commits", [])
    if commits:
        return commits[-1].get("id", "")
    return payload.get("checkout_sha", "")


def _get_commit_message(payload: dict[str, Any]) -> str:
    """获取 commit message。"""
    commits = payload.get("commits", [])
    if commits:
        return commits[-1].get("message", "")
    return ""


def extract_repo_path(repo_url: str) -> str | None:
    """从仓库 URL 中提取 namespace/repo 路径。"""
    for pattern in REPO_URL_PATTERNS:
        match = pattern.search(repo_url.strip())
        if match:
            return match.group("path").rstrip("/")
    return repo_url.strip().rstrip("/").split("/")[-2] if "/" in repo_url else repo_url


def clone_repo(repo_url: str, branch: str, target_dir: str) -> bool:
    """clone 远程仓库到本地目录。

    Args:
        repo_url: 仓库 URL
        branch: 分支名
        target_dir: 目标目录

    Returns:
        clone 是否成功

    Note:
        仓库地址来自外部（Webhook 载荷），先做 SSRF 护栏：只允许公网 http(s)。
        无法确认安全的地址直接判为失败，不发起网络请求。
    """
    try:
        assert_safe_outbound_url(repo_url, purpose="Webhook 仓库地址")
    except UnsafeInputError as exc:
        logger.error("拒绝 clone 不安全的仓库地址: %s", exc)
        return False

    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", branch, repo_url, target_dir],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode != 0:
            logger.error("git clone 失败: %s", result.stderr[:500])
            return False
        logger.info("git clone 成功: %s -> %s", repo_url, target_dir)
        return True
    except FileNotFoundError:
        logger.error("git 未安装，无法 clone")
        return False
    except subprocess.TimeoutExpired:
        logger.error("git clone 超时: %s", repo_url)
        return False
    except Exception as e:
        logger.error("git clone 异常: %s", e)
        return False
