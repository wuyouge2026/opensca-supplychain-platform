"""FastAPI JWT 认证模块。

提供：
- 用户认证（基于配置的用户名/密码）
- JWT token 生成与验证
- 受保护路由装饰器
- 简单 RBAC（管理员/普通用户）
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any

from fastapi import Depends, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# 配置（可从环境变量覆盖）
# ─────────────────────────────────────────────

# JWT 密钥（生产环境应通过环境变量设置）
_JWT_SECRET = (
    os.environ.get("OPENSCA_JWT_SECRET")
    or os.environ.get("OPESCA_JWT_SECRET")
    or "opensca-dev-secret-change-in-production"
)
_JWT_ALGORITHM = "HS256"
_JWT_EXPIRY_HOURS = int(
    os.environ.get("OPENSCA_JWT_EXPIRY")
    or os.environ.get("OPESCA_JWT_EXPIRY", "24")
)
_REQUIRE_AUTH = (
    os.environ.get("OPENSCA_REQUIRE_AUTH")
    or os.environ.get("OPESCA_REQUIRE_AUTH", "false")
).lower() in {"1", "true", "yes", "on"}
_ALLOW_DEFAULT_USERS = (
    os.environ.get("OPENSCA_ALLOW_DEFAULT_USERS")
    or os.environ.get("OPESCA_ALLOW_DEFAULT_USERS", "true")
).lower() in {"1", "true", "yes", "on"}

# 默认用户（生产环境应通过配置文件或环境变量设置）
_DEFAULT_USERS = {
    "admin": {
        "password": "admin123",
        "role": "admin",
        "name": "管理员",
        "tenant_id": "",
        "workspace_ids": [],
        "project_ids": [],
        "permissions": ["*"],
    },
    "user": {
        "password": "user123",
        "role": "user",
        "name": "普通用户",
        "tenant_id": "",
        "workspace_ids": [],
        "project_ids": [],
        "permissions": [],
    },
}

# 从环境变量读取用户配置（JSON 格式）
_USER_CONFIG = os.environ.get("OPENSCA_USERS") or os.environ.get("OPESCA_USERS", "")
if _USER_CONFIG:
    try:
        _USERS = json.loads(_USER_CONFIG)
    except json.JSONDecodeError:
        logger.warning("OPENSCA_USERS/OPESCA_USERS 不是合法 JSON，回退到默认用户配置")
        _USERS = _DEFAULT_USERS if _ALLOW_DEFAULT_USERS else {}
else:
    _USERS = _DEFAULT_USERS if _ALLOW_DEFAULT_USERS else {}

if _REQUIRE_AUTH and _JWT_SECRET == "opensca-dev-secret-change-in-production":
    logger.warning("已启用认证强制模式，但仍在使用开发 JWT 密钥，请设置 OPENSCA_JWT_SECRET")
if _REQUIRE_AUTH and _ALLOW_DEFAULT_USERS:
    logger.warning("已启用认证强制模式，但默认用户仍可用，请设置 OPENSCA_USERS 并关闭默认用户")

# HTTP Bearer 安全方案
_security = HTTPBearer(auto_error=False)


def is_auth_required() -> bool:
    """返回服务是否要求业务接口强制认证。"""
    return _REQUIRE_AUTH


def hash_password(password: str, salt: str | None = None) -> str:
    """生成 PBKDF2 密码哈希，格式为 pbkdf2_sha256$iterations$salt$hash。"""
    salt = salt or secrets.token_hex(16)
    iterations = 260000
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    ).hex()
    return f"pbkdf2_sha256${iterations}${salt}${digest}"


def _verify_password(password: str, stored: str) -> bool:
    """验证密码，兼容开发期明文和生产 PBKDF2 哈希。"""
    if stored.startswith("pbkdf2_sha256$"):
        try:
            _, iterations, salt, expected = stored.split("$", 3)
            digest = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                int(iterations),
            ).hex()
            return hmac.compare_digest(digest, expected)
        except (ValueError, TypeError):
            return False
    if stored.startswith("sha256$"):
        expected = stored.split("$", 1)[1]
        digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(digest, expected)
    return hmac.compare_digest(stored, password)


def _as_str_list(value: Any) -> list[str]:
    """将环境变量中的 scope 字段规整为字符串列表。"""
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item)]
    return [str(value)] if str(value) else []


def _create_token(username: str, role: str) -> str:
    """创建 JWT token。

    由于不依赖 PyJWT 库，使用简易 HMAC 签名实现。

    Args:
        username: 用户名
        role: 角色

    Returns:
        JWT token 字符串
    """
    # Header
    header = {"alg": "HS256", "typ": "JWT"}
    # Payload
    now = int(time.time())
    user = _USERS.get(username, {})
    payload = {
        "sub": username,
        "role": role,
        "tenant_id": user.get("tenant_id", ""),
        "workspace_ids": _as_str_list(user.get("workspace_ids", [])),
        "project_ids": _as_str_list(user.get("project_ids", [])),
        "permissions": _as_str_list(user.get("permissions", [])),
        "iat": now,
        "exp": now + _JWT_EXPIRY_HOURS * 3600,
    }

    # Base64url 编码
    def _b64(data: bytes) -> str:
        import base64
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    header_b64 = _b64(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64(json.dumps(payload, separators=(",", ":")).encode())

    # 签名
    message = f"{header_b64}.{payload_b64}".encode()
    signature = hmac.new(
        _JWT_SECRET.encode(), message, hashlib.sha256
    ).digest()
    sig_b64 = _b64(signature)

    return f"{header_b64}.{payload_b64}.{sig_b64}"


def _verify_token(token: str) -> dict[str, Any] | None:
    """验证 JWT token。

    Args:
        token: JWT token 字符串

    Returns:
        Payload 字典（验证成功），或 None（验证失败）
    """
    try:
        import base64

        parts = token.split(".")
        if len(parts) != 3:
            return None

        header_b64, payload_b64, sig_b64 = parts

        # 验证签名
        message = f"{header_b64}.{payload_b64}".encode()
        expected_sig = hmac.new(
            _JWT_SECRET.encode(), message, hashlib.sha256
        ).digest()
        expected_sig_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode("ascii")

        # 使用 hmac.compare_digest 防止时序攻击
        if not hmac.compare_digest(sig_b64, expected_sig_b64):
            return None

        # 解码 payload
        # 添加填充
        padding = 4 - len(payload_b64) % 4
        if padding != 4:
            payload_b64 += "=" * padding
        payload_bytes = base64.urlsafe_b64decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))

        # 检查过期
        if payload.get("exp", 0) < time.time():
            return None

        return payload
    except Exception as e:
        logger.debug(f"Token 验证失败: {e}")
        return None


def authenticate(username: str, password: str) -> str | None:
    """验证用户名密码，返回 JWT token。

    Args:
        username: 用户名
        password: 密码

    Returns:
        JWT token（验证成功）或 None（验证失败）
    """
    user = _USERS.get(username)
    if not user:
        return None
    if not _verify_password(password, user.get("password", "")):
        return None
    return _create_token(username, user["role"])


def create_token_for_user(username: str) -> str | None:
    """为已存在用户重新签发 JWT token，用于刷新当前登录态。"""
    user = _USERS.get(username)
    if not user:
        return None
    return _create_token(username, user.get("role", "user"))


def get_user_info(username: str) -> dict[str, Any]:
    """返回用户展示信息。"""
    user = _USERS.get(username, {})
    return {
        "username": username,
        "role": user.get("role", "user"),
        "name": user.get("name", username),
        "tenant_id": user.get("tenant_id", ""),
        "workspace_ids": _as_str_list(user.get("workspace_ids", [])),
        "project_ids": _as_str_list(user.get("project_ids", [])),
        "permissions": _as_str_list(user.get("permissions", [])),
    }


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_security),
    access_token: str = Query("", alias="access_token"),
) -> dict[str, Any] | None:
    """FastAPI 依赖注入：获取当前用户信息。

    如果提供了有效的 Bearer token，返回用户信息。
    如果未提供 token，返回 None（允许未认证访问）。

    Args:
        credentials: HTTP Bearer 凭据

    Returns:
        用户信息字典，或 None
    """
    if credentials is None and not access_token:
        return None

    token = credentials.credentials if credentials else access_token
    payload = _verify_token(token)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="无效的认证凭据",
            headers={"WWW-Authenticate": "Bearer"},
        )

    username = payload.get("sub", "")
    user_info = get_user_info(username)
    user_info["role"] = payload.get("role", user_info.get("role", "user"))
    user_info["tenant_id"] = payload.get("tenant_id", user_info.get("tenant_id", ""))
    user_info["workspace_ids"] = _as_str_list(
        payload.get("workspace_ids", user_info.get("workspace_ids", []))
    )
    user_info["project_ids"] = _as_str_list(
        payload.get("project_ids", user_info.get("project_ids", []))
    )
    user_info["permissions"] = _as_str_list(
        payload.get("permissions", user_info.get("permissions", []))
    )
    return user_info


def require_auth(
    user: dict[str, Any] | None = Depends(get_current_user),
) -> dict[str, Any]:
    """要求用户必须已认证（依赖注入）。

    Args:
        user: 当前用户（来自 get_current_user）

    Returns:
        用户信息

    Raises:
        HTTPException: 未认证
    """
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="需要登录认证",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def is_admin(user: dict[str, Any] | None) -> bool:
    """判断当前用户是否为管理员。"""
    return bool(user and user.get("role") == "admin")


def has_permission(user: dict[str, Any] | None, permission: str) -> bool:
    """判断用户是否具备指定权限。管理员和 * 权限默认放行。"""
    if is_admin(user):
        return True
    permissions = set(_as_str_list((user or {}).get("permissions", [])))
    return "*" in permissions or permission in permissions


def require_admin(
    user: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    """要求用户必须为管理员（依赖注入）。

    Args:
        user: 当前用户

    Returns:
        用户信息

    Raises:
        HTTPException: 权限不足
    """
    if user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="需要管理员权限",
        )
    return user
