"""Webhook 配置持久化测试。

**为什么值得测**：配置原本只存在进程内 dict —— 重启即丢。而验签是 fail-closed，
丢失配置不会报错，只会让 CI 事件静默 401（"webhook 突然不触发了"），
属于最难归因的一类现场问题。这里把"重启后还在"钉住。
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import HTTPException

from opensca_scanner.service.routers import webhooks


class _FakeStorage:
    """最小存储替身：只需要 get_config / set_config（与 FileStorage/PostgresStorage 同契约）。"""

    def __init__(self, fail_on_read: bool = False, fail_on_write: bool = False):
        self.data: dict[str, Any] = {}
        self.fail_on_read = fail_on_read
        self.fail_on_write = fail_on_write
        self.reads = 0

    def get_config(self, key: str) -> dict[str, Any] | None:
        self.reads += 1
        if self.fail_on_read:
            raise RuntimeError("storage down")
        stored = self.data.get(key)
        return dict(stored["value"]) if isinstance(stored, dict) else None

    def set_config(self, key: str, value: dict[str, Any]) -> dict[str, Any]:
        if self.fail_on_write:
            raise RuntimeError("storage read-only")
        self.data[key] = {"key": key, "value": dict(value)}
        return {"key": key}


@pytest.fixture
def fake_storage(monkeypatch: pytest.MonkeyPatch):
    storage = _FakeStorage()
    monkeypatch.setattr(webhooks, "_get_storage", lambda: storage)
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False
    return storage


def _simulate_restart() -> None:
    """清掉进程内状态，模拟应用重启（持久化的部分应当仍在存储里）。"""
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False


def _config(name: str = "demo"):
    return webhooks.WebhookConfig(
        name=name,
        provider="gitlab",
        repo_url="https://gitlab.example.com/group/proj",
        secret="s3cret",
        branch_filter="main",
    )


def test_upsert_persists_and_masks(monkeypatch: pytest.MonkeyPatch) -> None:
    storage = _FakeStorage()
    monkeypatch.setattr(webhooks, "_get_storage", lambda: storage)
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False

    result = webhooks.upsert_webhook_config(_config(), user=None)

    stored = storage.data[webhooks.WEBHOOK_CONFIG_KEY]["value"]["configs"]
    assert "demo" in stored
    # secret 必须落库（验签要用），但响应里必须屏蔽
    assert stored["demo"]["secret"] == "s3cret"
    assert result["config"]["secret"] != "s3cret"


def test_configs_survive_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    storage = _FakeStorage()
    monkeypatch.setattr(webhooks, "_get_storage", lambda: storage)
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False
    webhooks.upsert_webhook_config(_config(), user=None)

    _simulate_restart()
    listed = webhooks.list_webhook_configs(user=None)

    assert [c["name"] for c in listed] == ["demo"]
    assert listed[0]["branch_filter"] == "main"


def test_delete_is_persisted(monkeypatch: pytest.MonkeyPatch) -> None:
    storage = _FakeStorage()
    monkeypatch.setattr(webhooks, "_get_storage", lambda: storage)
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False
    webhooks.upsert_webhook_config(_config(), user=None)

    webhooks.delete_webhook_config("demo", user=None)
    _simulate_restart()

    assert webhooks.list_webhook_configs(user=None) == []


def test_webhook_endpoint_loads_persisted_configs_before_verify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """重启后收到事件时，必须先加载持久化配置再验签，否则会静默 401。"""
    storage = _FakeStorage()
    monkeypatch.setattr(webhooks, "_get_storage", lambda: storage)
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False
    webhooks.upsert_webhook_config(_config(), user=None)
    _simulate_restart()

    with pytest.raises(HTTPException):
        # 载荷没签名 → 必然 401；关键是这一路已把配置读回来了
        import asyncio

        asyncio.run(webhooks._handle_webhook("gitlab", b"{}", {}))

    assert webhooks._configs_loaded is True
    assert "demo" in webhooks._webhook_configs


def test_corrupt_payload_is_tolerated(monkeypatch: pytest.MonkeyPatch) -> None:
    storage = _FakeStorage()
    storage.data[webhooks.WEBHOOK_CONFIG_KEY] = {"key": webhooks.WEBHOOK_CONFIG_KEY, "value": {"configs": "not-a-dict"}}
    monkeypatch.setattr(webhooks, "_get_storage", lambda: storage)
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False

    assert webhooks.list_webhook_configs(user=None) == []


def test_read_failure_does_not_break_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(webhooks, "_get_storage", lambda: _FakeStorage(fail_on_read=True))
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False

    # 读不出来按空表继续（验签 fail-closed，表现为 401，而不是 5xx）
    assert webhooks.list_webhook_configs(user=None) == []


def test_write_failure_keeps_current_process_effective(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(webhooks, "_get_storage", lambda: _FakeStorage(fail_on_write=True))
    webhooks._webhook_configs.clear()
    webhooks._configs_loaded = False

    result = webhooks.upsert_webhook_config(_config(), user=None)

    # 不回滚：本次已生效（并在日志里如实说明重启会丢）
    assert result["status"] == "ok"
    assert "demo" in webhooks._webhook_configs
