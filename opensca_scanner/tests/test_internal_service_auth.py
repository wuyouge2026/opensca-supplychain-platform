"""服务间调用身份（内部凭据 + 操作者声明）的守卫测试。

单一前门架构下，Java 后端在完成用户鉴权与租户判定后，持内部共享凭据调用本服务的
业务接口，并通过 ``X-OpenSCA-Actor*`` 声明操作者。本文件逐条锁死该机制的安全边界：
未配置凭据不成立、凭据不匹配拒绝、缺少操作者拒绝、无凭据仍为匿名。
"""

import pytest
from fastapi import HTTPException

from opensca_scanner.service.auth import get_current_user, require_auth


def _call(**kwargs):
    """以显式参数直接调用依赖函数（绕过 FastAPI 的 Depends/Header 注入）。"""
    params = {
        "credentials": None,
        "x_internal_token": "",
        "x_actor": "",
        "x_actor_role": "",
        "x_actor_tenant": "",
    }
    params.update(kwargs)
    return get_current_user(**params)


def test_service_call_with_valid_token_sets_actor_context(monkeypatch):
    """合法凭据 + 操作者声明：建立操作者上下文，角色大小写归一。"""
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "s3cr3t-internal")

    user = _call(
        x_internal_token="s3cr3t-internal",
        x_actor="alice",
        x_actor_role="ADMIN",
        x_actor_tenant="7",
    )

    assert user is not None
    assert user["username"] == "alice"
    # ADMIN/admin 大小写差异会让 is_admin 判定失真，必须归一为小写
    assert user["role"] == "admin"
    assert user["tenant_id"] == "7"


def test_wrong_internal_token_is_not_honored(monkeypatch):
    """凭据不匹配：不建立服务级信任（退化为匿名），受保护接口因此 401。"""
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "s3cr3t-internal")

    # 无效凭据不被采信，不得得到任何身份上下文
    assert _call(x_internal_token="wrong-token", x_actor="alice") is None

    # 受保护依赖在此上下文下必须拒绝
    with pytest.raises(HTTPException) as ex:
        require_auth(user=None)
    assert ex.value.status_code == 401


def test_missing_actor_is_rejected(monkeypatch):
    """持凭据但未声明操作者：拒绝，避免出现无身份的服务调用。"""
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "s3cr3t-internal")

    with pytest.raises(HTTPException) as ex:
        _call(x_internal_token="s3cr3t-internal", x_actor="   ")

    assert ex.value.status_code == 401


def test_service_auth_disabled_when_internal_token_not_configured(monkeypatch):
    """未配置内部凭据时该通道整体不成立（fail-closed），请求按匿名处理。"""
    monkeypatch.delenv("OPENSCA_INTERNAL_TOKEN", raising=False)

    assert _call(x_internal_token="s3cr3t-internal", x_actor="alice") is None


def test_no_credentials_returns_none(monkeypatch):
    """无任何凭据：返回匿名（是否拒绝由 require_auth 决定）。"""
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "s3cr3t-internal")

    assert _call() is None


def test_unknown_actor_falls_back_to_least_privilege(monkeypatch):
    """操作者不在本地用户表：不得继承管理员权限，退化为无权限普通用户。"""
    monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "s3cr3t-internal")

    user = _call(x_internal_token="s3cr3t-internal", x_actor="not-in-local-table")

    assert user is not None
    assert user["role"] == "user"
    assert user["permissions"] == []
