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
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# 配置（可从环境变量覆盖）
# ─────────────────────────────────────────────

# JWT 密钥（生产环境应通过环境变量设置）
_JWT_SECRET = os.environ.get(
    "OPESCA_JWT_SECRET",
    "opensca-dev-secret-change-in-production",
)
_JWT_ALGORITHM = "HS256"
_JWT_EXPIRY_HOURS = int(os.environ.get("OPESCA_JWT_EXPIRY", "24"))

# 默认用户（生产环境应通过配置文件或环境变量设置）
_DEFAULT_USERS = {
    "admin": {
        "password": "admin123",
        "role": "admin",
        "name": "管理员",
    },
    "user": {
        "password": "user123",
        "role": "user",
        "name": "普通用户",
    },
}

# 从环境变量读取用户配置（JSON 格式）
_USER_CONFIG = os.environ.get("OPESCA_USERS", "")
if _USER_CONFIG:
    try:
        _USERS = json.loads(_USER_CONFIG)
    except json.JSONDecodeError:
        _USERS = _DEFAULT_USERS
else:
    _USERS = _DEFAULT_USERS

# HTTP Bearer 安全方案
_security = HTTPBearer(auto_error=False)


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
    payload = {
        "sub": username,
        "role": role,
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
    if user["password"] != password:
        return None
    return _create_token(username, user["role"])


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_security),
) -> dict[str, Any] | None:
    """FastAPI 依赖注入：获取当前用户信息。
    
    如果提供了有效的 Bearer token，返回用户信息。
    如果未提供 token，返回 None（允许未认证访问）。
    
    Args:
        credentials: HTTP Bearer 凭据
        
    Returns:
        用户信息字典，或 None
    """
    if credentials is None:
        return None
    
    token = credentials.credentials
    payload = _verify_token(token)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="无效的认证凭据",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    username = payload.get("sub", "")
    user = _USERS.get(username, {})
    return {
        "username": username,
        "role": payload.get("role", "user"),
        "name": user.get("name", username),
    }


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
