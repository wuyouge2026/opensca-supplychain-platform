"""Bearer Token 认证。

Token 表来自环境变量 ``RULEHUB_TOKENS=name:token,name:token``：
- ``admin`` 角色：可发布（上传/同步/删除通道）
- 其他角色：只读（查询/下载），供各检测组件使用

Token 轮换：同一角色可并存多个 Token（如 ``admin:旧token,admin:新token``），
先在服务端加入新 Token → 组件/管理员切换 → 移除旧 Token，全程不中断服务。

为什么不用 JWT：规则库服务只区分"管理 / 只读"两档，静态 Token + HTTPS
即可满足内网服务间调用，省去签发与过期管理（YAGNI）。
"""

from __future__ import annotations

import hmac
import logging
import secrets

from fastapi import Depends, HTTPException, Request

logger = logging.getLogger(__name__)

ADMIN_ROLE = "admin"
READER_ROLE = "reader"

# 低于该长度的 Token 在启动时告警（仅提示强度不足，不输出 Token 本身）
MIN_TOKEN_LENGTH = 16


class TokenRegistry:
    """Token → 身份注册表。同一角色（同名）允许并存多个 Token 以支持轮换。"""

    def __init__(self, tokens: list[tuple[str, str]]):
        # [(token, identity)]；恒定时间比较逐条进行，Token 数量级很小（< 10）
        self._entries: list[tuple[str, dict[str, str]]] = []
        for name, token in tokens:
            role = ADMIN_ROLE if name == ADMIN_ROLE else READER_ROLE
            self._entries.append((token, {"name": name, "role": role}))

    def authenticate(self, bearer: str | None) -> dict[str, str] | None:
        """恒定时间比较，返回身份；未命中返回 None。"""
        if not bearer:
            return None
        for token, identity in self._entries:
            if hmac.compare_digest(token, bearer):
                return dict(identity)
        return None

    def roles_for(self, name: str) -> list[str]:
        return list({i["role"] for t, i in self._entries if i["name"] == name})


def _require(request: Request, admin_only: bool) -> dict[str, str]:
    registry: TokenRegistry = request.app.state.tokens
    header = request.headers.get("Authorization", "")
    bearer = header[7:].strip() if header.lower().startswith("bearer ") else None
    identity = registry.authenticate(bearer)
    if identity is None:
        raise HTTPException(status_code=401, detail="缺少或无效的 Bearer Token")
    if admin_only and identity["role"] != ADMIN_ROLE:
        raise HTTPException(status_code=403, detail="该操作需要 admin Token")
    return identity


def require_reader(request: Request) -> dict[str, str]:
    """只读访问（查询/下载）。"""
    return _require(request, admin_only=False)


def require_admin(request: Request) -> dict[str, str]:
    """管理访问（上传/同步/通道管理）。"""
    return _require(request, admin_only=True)


def generate_token() -> str:
    """生成符合强度要求的随机 Token（运维脚本/首次部署用）。"""
    return secrets.token_urlsafe(24)
