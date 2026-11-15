#!/usr/bin/env python3
"""GitHub App 集成引擎（R-11）。

覆盖 App 侧四件事（全部可离线单测；App 注册与私钥属于部署方配置）：

  1. App JWT（RS256，iss=app_id，10 分钟有效期）
  2. installation token 换取（POST /app/installations/{id}/access_tokens）
  3. check-run 创建（PR 行内注解：findings → annotations，单次 ≤50 条）
  4. webhook 签名验证（X-Hub-Signature-256，HMAC-SHA256 常量时间比较）

注册步骤（部署方）：GitHub → Settings → Developer settings → GitHub Apps →
新建 App（勾选 Checks: write、Pull requests: read）→ 下载私钥 →
环境变量：GITHUB_APP_ID / GITHUB_APP_PRIVATE_KEY_PEM / GITHUB_APP_INSTALLATION_ID /
GITHUB_APP_WEBHOOK_SECRET。

边界：webhook 收到 pull_request 事件后调用的 findings 查询通过可注入的
handler 完成（默认实现由部署方提供 repo→project 映射）。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Callable
from typing import Any

from opensca_scanner.core.scan_guard import assert_safe_outbound_url

_APP_JWT_TTL = 600  # GitHub 要求 <10 分钟


def generate_app_jwt(app_id: str | int, private_key_pem: str, now: float | None = None) -> str:
    """用 App 私钥签 RS256 JWT（GitHub App → API 的身份凭据）。"""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    now = int(now if now is not None else time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    # GitHub 硬性要求 exp - iat ≤ 600s（实测单测抓出过 660 的越界写法）；
    # 580s 留 20s 时钟偏移余量
    payload = {"iss": str(app_id), "iat": now, "exp": now + _APP_JWT_TTL - 20}

    def b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    signing_input = f"{b64(header)}.{b64(payload)}"
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()


def get_installation_token(app_jwt: str, installation_id: int | str,
                           http: Callable | None = None) -> str:
    """App JWT → installation token（调用方缓存到过期前）。"""
    http = http or _default_http()
    status, data = http(
        "POST", f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        app_jwt, None,
    )
    if status >= 300:
        raise RuntimeError(f"installation token 获取失败 HTTP {status}: {str(data)[:200]}")
    token = (data or {}).get("token") or ""
    if not token:
        raise RuntimeError("IdP 响应缺少 token")
    return token


def verify_webhook_signature(payload_body: bytes, signature_header: str,
                             webhook_secret: str) -> bool:
    """校验 X-Hub-Signature-256（sha256=<hex>），常量时间比较。"""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(webhook_secret.encode(), payload_body, hashlib.sha256).hexdigest()
    provided = signature_header.split("=", 1)[1].strip()
    return hmac.compare_digest(expected, provided)


def parse_pull_request_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    """从 pull_request webhook 载荷提取关键字段；非 PR 事件返回 None。"""
    if "pull_request" not in payload:
        return None
    pr = payload["pull_request"]
    return {
        "action": payload.get("action", ""),
        "repo_full": ((payload.get("repository") or {}).get("full_name")) or "",
        "pr_number": pr.get("number"),
        "head_sha": ((pr.get("head") or {}).get("sha")) or "",
        "branch": ((pr.get("head") or {}).get("ref")) or "",
        "clone_url": ((pr.get("head") or {}).get("repo") or {}).get("clone_url") or "",
    }


# GitHub check-run annotation level 映射（单次请求最多 50 条注解）
_SEVERITY_TO_LEVEL = {"critical": "failure", "high": "failure", "medium": "warning",
                      "low": "notice", "info": "notice"}
_MAX_ANNOTATIONS = 50


def build_check_run_payload(findings: list[dict[str, Any]], head_sha: str,
                            title: str = "OpenSCA Supply Chain Check") -> dict[str, Any]:
    """把平台发现转成 GitHub check-run 载荷（conclusion + 行内注解）。"""
    blocked = [f for f in findings or [] if str(f.get("severity")) in ("critical", "high")]
    conclusion = "failure" if blocked else "success"
    annotations = []
    for f in (findings or [])[:_MAX_ANNOTATIONS]:
        sev = str(f.get("severity") or "info").lower()
        annotations.append({
            # GitHub 注解要求仓库内相对路径；组件级发现落到摘要文件（docs/opensca-summary.md）
            "path": (f.get("path") or f.get("component_name") or "opensca-summary.md")
                .lstrip("/") or "opensca-summary.md",
            "start_line": int(f.get("start_line") or 1),
            "end_line": int(f.get("end_line") or f.get("start_line") or 1),
            "annotation_level": _SEVERITY_TO_LEVEL.get(sev, "notice"),
            "message": f"[{f.get('severity')}] {str(f.get('title') or f.get('rule_id') or '')[:180]}",
            "title": str(f.get("rule_id") or "finding"),
        })
    return {
        "name": title,
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": conclusion,
        "output": {
            "title": title,
            "summary": (
                f"OpenSCA 共报告 {len(findings or [])} 条发现"
                f"（critical/high {len(blocked)} 条，结论 {conclusion}）。"
                "详见平台风险中心。"
            ),
            "annotations": annotations,
        },
    }


def create_check_run(http: Callable, token: str, repo_full: str,
                     payload: dict[str, Any]) -> dict[str, Any]:
    """创建 check-run（注解出现在 PR 的 Files changed 行内）。"""
    status, data = http(
        "POST", f"https://api.github.com/repos/{repo_full}/check-runs", token, payload,
    )
    if status >= 300:
        raise RuntimeError(f"check-run 创建失败 HTTP {status}: {str(data)[:200]}")
    return data or {}


def _default_http():
    """标准库 HTTP（单测注入 mock）。"""

    def http(method: str, url: str, token: str, body: dict | None = None) -> tuple[int, Any]:
        import urllib.error
        import urllib.request

        assert_safe_outbound_url(url, purpose="GitHub API（升级 PR 推送）")
        req = urllib.request.Request(url, method=method)  # noqa: S310 — URL 已过出站白名单
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Accept", "application/vnd.github+json")
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(  # noqa: S310 — 已由 assert_safe_outbound_url 校验
                req, data=data, timeout=60
            ) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    return http
