"""SCM 凭据注入测试（私有仓库 clone）。

三条重点：
1. 令牌**不能**出现在命令行参数里 —— argv 对同机任意用户 `ps` 可见，泄露即等于泄露凭据；
2. **非 https 不注入凭据** —— 明文通道上发 Authorization 就是把令牌交出去；
3. 没配令牌时不产生任何凭据相关环境变量 —— 避免"看起来配了"的错觉。
"""

from __future__ import annotations

import base64

import pytest

from opensca_scanner.core.analysis import webhook_handler


class _Result:
    returncode = 0
    stdout = ""
    stderr = ""


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> dict:
    calls: dict = {}

    def fake_run(cmd, capture_output=True, text=True, timeout=300, env=None):  # noqa: ARG001
        calls["cmd"] = cmd
        calls["env"] = env or {}
        return _Result()

    monkeypatch.setattr(webhook_handler.subprocess, "run", fake_run)
    # 出站安全另由 scan_guard 的测试覆盖，这里不触网
    monkeypatch.setattr(webhook_handler, "assert_safe_outbound_url", lambda *a, **k: None)
    monkeypatch.delenv("OPENSCA_SCM_TOKEN", raising=False)
    monkeypatch.delenv("OPENSCA_SCM_USERNAME", raising=False)
    return calls


def _decode(header: str) -> str:
    return base64.b64decode(header.split("Basic ", 1)[1]).decode()


def test_token_injected_via_env_not_argv(captured: dict, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("OPENSCA_SCM_TOKEN", "tok-123")

    assert webhook_handler.clone_repo("https://gitlab.example.com/g/p.git", "main", str(tmp_path))

    env = captured["env"]
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_KEY_0"] == "http.extraHeader"
    assert _decode(env["GIT_CONFIG_VALUE_0"]) == "oauth2:tok-123"
    assert all("tok-123" not in str(part) for part in captured["cmd"])
    # 不借用宿主机缓存凭据、也不触发交互式助手
    assert captured["cmd"][:3] == ["git", "-c", "credential.helper="]


def test_explicit_token_and_username_are_used(captured: dict, tmp_path) -> None:
    webhook_handler.clone_repo(
        "https://github.com/o/r.git", "main", str(tmp_path), token="ghp_x", username="x-access-token"
    )

    assert _decode(captured["env"]["GIT_CONFIG_VALUE_0"]) == "x-access-token:ghp_x"


def test_plain_http_never_gets_credentials(captured: dict, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("OPENSCA_SCM_TOKEN", "tok-123")

    webhook_handler.clone_repo("http://gitlab.example.com/g/p.git", "main", str(tmp_path))

    assert "GIT_CONFIG_COUNT" not in captured["env"]
    assert "GIT_CONFIG_VALUE_0" not in captured["env"]


def test_no_token_means_no_credential_env(captured: dict, tmp_path) -> None:
    webhook_handler.clone_repo("https://gitlab.example.com/g/p.git", "main", str(tmp_path))

    assert "GIT_CONFIG_COUNT" not in captured["env"]
    # 但仍必须关掉交互提示：否则需要凭据时会在无 tty 的容器里挂到超时
    assert captured["env"]["GIT_TERMINAL_PROMPT"] == "0"


def test_failed_clone_returns_false(captured: dict, tmp_path, monkeypatch) -> None:
    class _Fail:
        returncode = 128
        stdout = ""
        stderr = "fatal: repository not found"

    monkeypatch.setattr(webhook_handler.subprocess, "run", lambda *a, **k: _Fail())

    assert webhook_handler.clone_repo("https://gitlab.example.com/g/p.git", "main", str(tmp_path)) is False
