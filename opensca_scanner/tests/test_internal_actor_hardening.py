"""内部凭据身份声明的收窄测试（对应问题清单第 5 项）。

历史缺陷：持内部共享凭据即可用 ``X-OpenSCA-Actor-Role`` 自报**任意角色**，
没有任何白名单、没有开关、身份里也没有痕迹——凭据一旦泄露等于任意用户 + 任意租户。

彻底消除需要 Java 转发用户自己的签名令牌（跨语言契约变更），本文件锁住修复后
达成的三道收窄，防止回退：

1. 角色必须是白名单内的已知角色；
2. admin 声明可被 ``OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR=0`` 整体关闭；
3. 返回的身份带 ``auth_source="internal-token"``，让审计能区分服务代发。
"""

import pytest
from fastapi import HTTPException

from opensca_scanner.service import auth


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("OPENSCA_INTERNAL_ACTOR_ROLES", raising=False)
    monkeypatch.delenv("OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR", raising=False)


class TestRoleAllowlist:
    def test_known_role_is_accepted(self):
        info = auth._service_actor_info("alice", "analyst", "tenant-a")
        assert info["role"] == "analyst"
        assert info["tenant_id"] == "tenant-a"

    def test_role_is_lowercased(self):
        info = auth._service_actor_info("alice", "ANALYST", "")
        assert info["role"] == "analyst"

    def test_unknown_role_is_rejected(self):
        """任意角色字符串不得生效（否则等于给内部凭据开提权后门）。"""
        with pytest.raises(HTTPException) as exc:
            auth._service_actor_info("alice", "superadmin", "")
        assert exc.value.status_code == 403

    def test_custom_allowlist_is_honoured(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_INTERNAL_ACTOR_ROLES", "analyst,viewer")
        assert auth._service_actor_info("a", "viewer", "")["role"] == "viewer"
        with pytest.raises(HTTPException):
            auth._service_actor_info("a", "admin", "")

    def test_empty_role_keeps_local_role(self):
        """未声明角色时沿用本地用户表，不做覆盖。"""
        info = auth._service_actor_info("nobody", "", "")
        assert info["role"] == "user"


class TestAdminClaimGate:
    def test_admin_allowed_by_default(self):
        """默认允许：Java 会以管理员身份代理 /system/config 等端点。"""
        info = auth._service_actor_info("alice", "admin", "")
        assert info["role"] == "admin"

    @pytest.mark.parametrize("value", ["0", "false", "no", "off"])
    def test_admin_can_be_disabled(self, monkeypatch, value):
        monkeypatch.setenv("OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR", value)
        with pytest.raises(HTTPException) as exc:
            auth._service_actor_info("alice", "admin", "")
        assert exc.value.status_code == 403

    def test_admin_gate_does_not_affect_other_roles(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_INTERNAL_ALLOW_ADMIN_ACTOR", "0")
        assert auth._service_actor_info("alice", "viewer", "")["role"] == "viewer"


class TestAuditTraceability:
    def test_identity_is_marked_as_service_issued(self):
        info = auth._service_actor_info("alice", "analyst", "t1")
        assert info["auth_source"] == "internal-token"
        assert info["service_impersonation"] is True


class TestGetCurrentUserIntegration:
    @pytest.fixture()
    def credentials(self):
        return None

    def test_valid_internal_token_uses_actor_headers(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "tok-123456")
        info = auth.get_current_user(
            credentials=None,
            x_internal_token="tok-123456",
            x_actor="alice",
            x_actor_role="analyst",
            x_actor_tenant="t1",
        )
        assert info["username"] == "alice"
        assert info["role"] == "analyst"
        assert info["auth_source"] == "internal-token"

    def test_wrong_token_falls_back_to_anonymous(self, monkeypatch):
        """错误凭据不得进入服务代发分支（也不能凭 actor 头获得身份）。"""
        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "tok-123456")
        info = auth.get_current_user(
            credentials=None,
            x_internal_token="wrong",
            x_actor="alice",
            x_actor_role="admin",
            x_actor_tenant="t1",
        )
        assert info is None

    def test_missing_actor_is_401(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "tok-123456")
        with pytest.raises(HTTPException) as exc:
            auth.get_current_user(
                credentials=None,
                x_internal_token="tok-123456",
                x_actor="",
                x_actor_role="",
                x_actor_tenant="",
            )
        assert exc.value.status_code == 401

    def test_unknown_role_via_http_path_is_403(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_INTERNAL_TOKEN", "tok-123456")
        with pytest.raises(HTTPException) as exc:
            auth.get_current_user(
                credentials=None,
                x_internal_token="tok-123456",
                x_actor="alice",
                x_actor_role="root",
                x_actor_tenant="",
            )
        assert exc.value.status_code == 403
