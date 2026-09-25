"""IM 告警渠道适配器测试。

重点不在"能不能发"，而在三件事：
1. **payload 结构**必须符合各 IM 的实际约定（否则现场表现为"发送成功但群里没消息"）；
2. 未配置 ⇒ 不发请求、返回 False、不抛异常（不能因为没配告警就影响扫描）；
3. **日志脱敏**：webhook URL 里带 token，日志只能出现 scheme://host。
"""

from __future__ import annotations

import httpx
import pytest

from opensca_scanner.core.alerting import AlertEvent
from opensca_scanner.core.alerting_channels import (
    SlackNotifier,
    TeamsNotifier,
    WeComNotifier,
    _safe_label,
    build_notifiers,
)


def _event() -> AlertEvent:
    return AlertEvent(
        event_type="scan_completed",
        project_name="示例项目",
        overall_score=81.2,
        overall_level="High",
        total_findings=38,
        critical_count=2,
        high_count=6,
        scan_id="58",
        report_url="http://opensca.example.com/reports/58",
    )


def test_wecom_payload_is_markdown():
    payload = WeComNotifier("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=secret").build_payload(_event())

    assert payload["msgtype"] == "markdown"
    content = payload["markdown"]["content"]
    assert "示例项目" in content
    assert "81.2" in content
    assert "严重 2" in content


def test_slack_payload_is_text():
    payload = SlackNotifier("https://hooks.slack.com/services/T/B/X").build_payload(_event())

    assert payload["text"]
    assert "High" in payload["text"]


def test_teams_payload_is_message_card():
    payload = TeamsNotifier("https://outlook.office.com/webhook/x").build_payload(_event())

    assert payload["@type"] == "MessageCard"
    assert payload["title"].endswith("High")


def test_unconfigured_channel_does_not_send(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_post(*args, **kwargs):  # pragma: no cover
        raise AssertionError("未配置渠道不应发起请求")

    monkeypatch.setattr(httpx, "post", fail_post)

    assert WeComNotifier("").send_event(_event()) is False
    assert WeComNotifier("").send_alert(_event()) is False


def test_http_error_returns_false_without_raising(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Resp:
        status_code = 400
        text = "invalid webhook"

    monkeypatch.setattr(httpx, "post", lambda *a, **k: _Resp())

    assert WeComNotifier("https://qyapi.weixin.qq.com/x?key=k").send_event(_event()) is False


def test_send_success_returns_true(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Resp:
        status_code = 200
        text = "ok"

    calls: dict[str, object] = {}

    def fake_post(url, json=None, timeout=None):
        calls["url"] = url
        calls["payload"] = json
        return _Resp()

    monkeypatch.setattr(httpx, "post", fake_post)

    assert SlackNotifier("https://hooks.slack.com/services/T/B/X").send_event(_event()) is True
    assert calls["url"] == "https://hooks.slack.com/services/T/B/X"
    assert "text" in calls["payload"]


def test_build_notifiers_only_configured_and_stable_order():
    notifiers = build_notifiers({"slack": "https://hooks.slack.com/x", "wecom": "  "})

    assert [n.channel for n in notifiers] == ["slack"]


def test_safe_label_hides_token():
    label = _safe_label("https://hooks.slack.com/services/T000/B000/SECRET")

    assert label == "https://hooks.slack.com"
    assert "SECRET" not in label
