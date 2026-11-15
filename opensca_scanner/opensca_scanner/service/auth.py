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

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# 配置（可从环境变量覆盖）
# ─────────────────────────────────────────────

# JWT 密钥（必须由环境变量提供；缺失时不使用任何可预测的默认值）
_JWT_SECRET = os.environ.get("OPENSCA_JWT_SECRET") or os.environ.get("OPESCA_JWT_SECRET") or ""
_JWT_ALGORITHM = "HS256"
_JWT_EXPIRY_HOURS = int(
    os.environ.get("OPENSCA_JWT_EXPIRY")
    or os.environ.get("OPESCA_JWT_EXPIRY", "24")
)
# 认证默认强制开启（fail-closed）：只有显式设为 false/0 才关闭
_REQUIRE_AUTH = (
    os.environ.get("OPENSCA_REQUIRE_AUTH")
    or os.environ.get("OPESCA_REQUIRE_AUTH", "true")
).lower() in {"1", "true", "yes", "on"}

# 用户只来自环境变量 OPENSCA_USERS（JSON）。
# 代码中不再内置任何账号与口令：内置默认账号等同于公开凭据，
# 属 AGENTS.md 明令禁止的硬编码密码。
_USER_CONFIG = os.environ.get("OPENSCA_USERS") or os.environ.get("OPESCA_USERS", "")
_USERS: dict[str, dict[str, Any]] = {}
if _USER_CONFIG:
    try:
        _parsed_users = json.loads(_USER_CONFIG)
    except json.JSONDecodeError:
        logger.error("OPENSCA_USERS/OPESCA_USERS 不是合法 JSON，未加载任何用户")
    else:
        if isinstance(_parsed_users, dict):
            _USERS = _parsed_users
        else:
            logger.error("OPENSCA_USERS/OPESCA_USERS 必须是 JSON 对象，未加载任何用户")

if not _JWT_SECRET:
    if _REQUIRE_AUTH:
        # 与 Java / compose / Helm 保持一致：缺失必需密钥时不启动（fail-fast），
        # 避免以临时随机会话密钥跑起来（多进程或重启后登录态全部失效）。
        raise RuntimeError(
            "OPENSCA_REQUIRE_AUTH=true 但未配置 OPENSCA_JWT_SECRET：拒绝启动。"
            "请在环境变量或 .env 中提供至少 32 字节的随机密钥。"
        )
    # 认证已显式关闭（仅限联调）：仍生成进程级随机密钥，不引入可预测的固定密钥
    _JWT_SECRET = secrets.token_urlsafe(48)
    logger.warning("认证已关闭且未配置 OPENSCA_JWT_SECRET，已生成进程级随机密钥")
if os.environ.get("OPENSCA_ALLOW_DEFAULT_USERS", "").lower() in {"1", "true", "yes", "on"}:
    logger.warning(
        "OPENSCA_ALLOW_DEFAULT_USERS 已废弃：内置默认账号已移除，"
        "请改用 OPENSCA_USERS 注入用户配置"
    )
if not _USERS:
    logger.error(
        "未配置任何用户（OPENSCA_USERS 为空），/auth/login 将始终失败；"
        "请通过 OPENSCA_USERS 环境变量注入账号"
    )

# 内部服务间调用凭据（Java 后端 → 扫描服务）。fail-closed：未配置时内部接口整体拒绝。
# 注：凭据在**调用时**读取（见 _internal_token），便于测试覆盖与运行期调整。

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


# 服务间调用（Java 后端 → 本服务）的身份声明头。
# 仅在请求同时持有内部共享凭据（OPENSCA_INTERNAL_TOKEN）时才被信任；
# 未配置内部凭据时这些头一律不生效（fail-closed）。
SERVICE_ACTOR_HEADER = "X-OpenSCA-Actor"
SERVICE_ROLE_HEADER = "X-OpenSCA-Actor-Role"
SERVICE_TENANT_HEADER = "X-OpenSCA-Actor-Tenant"

# 内部凭据可声明的角色白名单（问题清单第 5 项）。
# 为什么需要：内部共享凭据 + 自报身份头意味着"持凭据即可任意冒充"。彻底消除需要
# 由 Java 转发用户自己的签名令牌（跨语言契约变更），在此之前用三道收窄：
#   1. 角色必须是已知角色，不接受任意新角色字符串；
#   2. 是否允许声明 admin 由 OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR 显式控制
#      （默认允许：Java 会以管理员身份代理 /system/config 这类端点；收紧为 0 时
#      内部调用无法再提权到管理员，代价是该类代理端点返回 403）；
#   3. 身份带 auth_source=internal-token 标记，便于审计区分"真人 JWT"与"服务代发"。
DEFAULT_INTERNAL_ACTOR_ROLES = ("admin", "analyst", "viewer", "auditor", "user")
_INTERNAL_ROLES_ENV = "OPENSCA_INTERNAL_ACTOR_ROLES"
_ALLOW_ADMIN_ACTOR_ENV = "OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR"


def _internal_actor_roles() -> set[str]:
    """内部凭据允许声明的角色集合（每次调用读取，便于运行时调整）。

    Returns:
        角色集合（小写）；未配置时使用 :data:`DEFAULT_INTERNAL_ACTOR_ROLES`。
    """
    raw = (os.environ.get(_INTERNAL_ROLES_ENV) or "").strip()
    if not raw:
        return {r.lower() for r in DEFAULT_INTERNAL_ACTOR_ROLES}
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _allow_admin_actor() -> bool:
    """内部凭据是否允许声明 admin 角色（默认允许，置 0/false 关闭）。"""
    raw = (os.environ.get(_ALLOW_ADMIN_ACTOR_ENV) or "").strip().lower()
    if not raw:
        return True
    return raw in {"1", "true", "yes", "on"}


def _service_actor_info(actor: str, role: str, tenant: str) -> dict[str, Any]:
    """构造服务间调用的操作者上下文。

    调用方（Java 后端）已持有内部共享凭据，视为受信任的判定方；其声明的角色与
    租户用于本服务的授权与范围判定。角色统一转小写，避免 "ADMIN"/"admin" 这类
    大小写差异导致授权判定失真（本地用户表不存在该用户时退化为最小权限）。

    安全约束（问题清单第 5 项）：声明角色必须落在白名单内，且 admin 声明可通过
    ``OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR=0`` 整体关闭。返回的身份带
    ``auth_source="internal-token"``，让下游审计能区分服务代发与真人令牌。

    Args:
        actor: 操作者用户名（由调用方声明）
        role: 操作者角色（为空则沿用本地用户表）
        tenant: 操作者租户（为空则沿用本地用户表）

    Returns:
        用户信息字典

    Raises:
        HTTPException: 403（声明角色不在白名单，或已禁用 admin 声明）
    """
    user_info = get_user_info(actor)
    declared = (role or "").strip().lower()
    if declared:
        allowed = _internal_actor_roles()
        if declared not in allowed:
            logger.warning(
                "拒绝内部调用的角色声明: actor=%s role=%s 允许=%s",
                actor,
                declared,
                sorted(allowed),
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"内部调用声明的角色不被允许: {declared}",
            )
        if declared == "admin" and not _allow_admin_actor():
            logger.warning(
                "拒绝内部调用声明 admin（%s 已关闭）: actor=%s", _ALLOW_ADMIN_ACTOR_ENV, actor
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="内部调用不得声明管理员身份（已由 OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR 关闭）",
            )
        user_info["role"] = declared
    if tenant and tenant.strip():
        user_info["tenant_id"] = tenant.strip()
    # 审计可区分：这是服务代发的身份，不是用户自己出示的令牌
    user_info["auth_source"] = "internal-token"
    user_info["service_impersonation"] = True
    return user_info



def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_security),
    x_internal_token: str = Header("", alias="X-Internal-Token"),
    x_actor: str = Header("", alias=SERVICE_ACTOR_HEADER),
    x_actor_role: str = Header("", alias=SERVICE_ROLE_HEADER),
    x_actor_tenant: str = Header("", alias=SERVICE_TENANT_HEADER),
) -> dict[str, Any] | None:
    """FastAPI 依赖注入：获取当前用户信息。

    支持两种凭据来源：
    1. 浏览器用户：``Authorization: Bearer <用户 JWT>``（原有行为）。
    2. 服务间调用：``X-Internal-Token`` + 操作者声明。单一前门架构下，Java 后端
       在完成用户鉴权与租户判定后调用本服务，不再需要跨服务用户令牌互认。

    未提供任何凭据时返回 None（由 require_auth 决定是否拒绝）。

    Args:
        credentials: HTTP Bearer 凭据
        x_internal_token: 服务间共享凭据
        x_actor: 操作者用户名（服务间调用时必填）
        x_actor_role: 操作者角色（可选）
        x_actor_tenant: 操作者租户（可选）

    Returns:
        用户信息字典，或 None
    """
    # 服务间调用：调用方已持内部共享凭据，按调用方声明的操作者建立上下文。
    expected = _internal_token()
    if expected and x_internal_token and hmac.compare_digest(x_internal_token, expected):
        actor = (x_actor or "").strip()
        if not actor:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="服务间调用缺少操作者身份声明",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return _service_actor_info(actor, x_actor_role, x_actor_tenant)

    # 只接受 Authorization 头：不再支持 ?access_token= / ?token=
    # （避免令牌进入浏览器历史、Referer、网关 access log 与共享链接）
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


def _internal_token() -> str:
    """读取内部接口共享凭据（每次调用时读取，而非模块导入时固化）。

    Returns:
        已配置的共享凭据；未配置时为空字符串（调用方据此 fail-closed 拒绝）。
    """
    return (os.environ.get("OPENSCA_INTERNAL_TOKEN") or "").strip()


def _internal_token_previous() -> str:
    """读取上一代内部凭据（A-09 双 key 平滑轮换宽限期）。

    轮换流程：配置新的 OPENSCA_INTERNAL_TOKEN 并把旧值放入
    OPENSCA_INTERNAL_TOKEN_PREVIOUS → 重启两侧服务 → 所有调用方更新到新 token →
    宽限期结束后移除 PREVIOUS。校验时两代凭据均被接受（常量时间比较），
    保证轮换期间扫描回调/派发不中断。

    Returns:
        上一代凭据；未配置时为空字符串。
    """
    return (os.environ.get("OPENSCA_INTERNAL_TOKEN_PREVIOUS") or "").strip()


def require_internal_token(
    x_internal_token: str = Header("", alias="X-Internal-Token"),
) -> None:
    """校验内部接口（``/api/internal/**``）的服务间调用凭据。

    内部接口只能被受信任的调用方（如 Java 后端）访问，因此使用独立于用户 JWT 的
    共享密钥，并且 **fail-closed**：未配置密钥时拒绝所有调用，而不是放行。

    Args:
        x_internal_token: 请求头 ``X-Internal-Token`` 中的共享密钥。

    Raises:
        HTTPException: 503（未配置内部凭据）或 401（凭据缺失/不匹配）。
    """
    expected = _internal_token()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="内部接口未启用：请配置 OPENSCA_INTERNAL_TOKEN",
        )
    # A-09 双 key 轮换宽限期：当前代或上一代凭据均被接受（各自常量时间比较，
    # 不因轮换窗口引入时序侧信道）
    previous = _internal_token_previous()
    if previous and x_internal_token and hmac.compare_digest(x_internal_token, previous):
        return
    if not x_internal_token or not hmac.compare_digest(x_internal_token, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="内部调用凭据无效",
        )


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
