"""Webhook 自动触发扫描处理器。

支持 GitLab / GitHub 推送事件，自动 clone 代码并触发扫描。
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import subprocess
from typing import Any
from urllib.parse import urlparse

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


def _basic_auth_header(repo_url: str, *, token: str, username: str) -> str:
    """按需构造 Basic 鉴权头（无令牌、或非 https 时返回空串）。

    为什么非 https 不带凭据：明文 http 上发 Authorization 等于把令牌交出去。
    为什么不额外校验 host 是否在白名单：公开托管（github.com）上的私有仓库同样需要令牌，
    而“出站是否安全”已由 :func:`assert_safe_outbound_url` 单独把关。
    """
    resolved_token = (token or os.environ.get("OPENSCA_SCM_TOKEN", "")).strip()
    if not resolved_token:
        return ""
    if (urlparse(repo_url).scheme or "").lower() != "https":
        logger.warning("仓库地址非 https，已跳过凭据注入（避免明文泄露令牌）")
        return ""
    # 默认用户名按 GitLab 约定用 oauth2；GitHub 可显式用 OPENSCA_SCM_USERNAME=x-access-token
    resolved_user = (username or os.environ.get("OPENSCA_SCM_USERNAME", "") or "oauth2").strip()
    raw = f"{resolved_user}:{resolved_token}".encode()
    return "Authorization: Basic " + base64.b64encode(raw).decode()


def clone_repo(
    repo_url: str,
    branch: str,
    target_dir: str,
    token: str = "",
    username: str = "",
) -> bool:
    """clone 远程仓库到本地目录。

    Args:
        repo_url: 仓库 URL
        branch: 分支名
        target_dir: 目标目录
        token: 私有仓库令牌；为空时取 ``OPENSCA_SCM_TOKEN``
        username: 令牌对应用户名；为空时取 ``OPENSCA_SCM_USERNAME``，再退到 ``oauth2``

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

    env = dict(os.environ)
    # GIT_TERMINAL_PROMPT=0：需要凭据而没配时立即失败，而不是在无 tty 的容器里挂到超时
    env["GIT_TERMINAL_PROMPT"] = "0"
    auth_header = _basic_auth_header(repo_url, token=token, username=username)
    # credential.helper= 置空：不借用宿主机缓存的凭据、也不触发交互式辅助程序
    cmd = ["git", "-c", "credential.helper="]
    if auth_header:
        # 令牌走环境变量（GIT_CONFIG_*）而不是命令行参数：argv 对同机任意用户 ps 可见，
        # 而这里带的是 Authorization 头，泄露即等于泄露凭据。
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = auth_header
    root_cmd = ["git", "-c", "credential.helper="]
    branch_args: list[str] = []
    if (branch or "").strip():
        # 分支为空时不传 --branch：让 git 用仓库默认分支
        # （硬编码 main 会在默认分支为 master 的仓库上直接失败）
        branch_args = ["--branch", branch.strip()]

    # 先试浅克隆（快），失败再退完整 clone：并非所有服务端都支持 shallow ——
    # dumb HTTP 会直接报 “dumb http transport does not support shallow capabilities”（实测），
    # 内网代理/自建服务也有类似限制。直接失败会把“本来能用的仓库”判成不可用。
    attempts = [
        root_cmd + ["clone", "--depth", "1", *branch_args, repo_url, target_dir],
        root_cmd + ["clone", *branch_args, repo_url, target_dir],
    ]
    try:
        last_error = ""
        for index, cmd in enumerate(attempts):
            if index > 0:
                shutil.rmtree(target_dir, ignore_errors=True)  # 清掉上一次的半成品
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                env=env,
            )
            if result.returncode == 0:
                if index > 0:
                    logger.warning("浅克隆不被服务端支持，已退回完整 clone: %s", repo_url)
                logger.info("git clone 成功: %s -> %s", repo_url, target_dir)
                return True
            last_error = (result.stderr or "")[-500:]
        logger.error("git clone 失败: %s", last_error)
        return False
    except FileNotFoundError:
        logger.error("git 未安装，无法 clone")
        return False
    except subprocess.TimeoutExpired:
        logger.error("git clone 超时: %s", repo_url)
        return False
    except Exception as e:
        logger.error("git clone 异常: %s", e)
        return False
