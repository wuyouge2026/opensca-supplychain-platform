"""告警推送系统测试。"""

import pytest

from opensca_scanner.core.alerting import (
    AlertEvent,
    AlertManager,
    EmailNotifier,
    WebhookNotifier,
    WebSocketNotifier,
)


class TestAlertEvent:
    """告警事件测试。"""

    def test_event_creation(self):
        event = AlertEvent(
            event_type="scan_completed",
            project_name="test-project",
            overall_score=85.0,
            overall_level="high",
            total_findings=5,
            critical_count=1,
            high_count=2,
            scan_id="abc123",
        )
        assert event.event_type == "scan_completed"
        assert event.overall_score == 85.0

    def test_to_dict(self):
        event = AlertEvent(
            event_type="scan_completed",
            project_name="test",
            overall_score=75.0,
            overall_level="medium",
            total_findings=3,
        )
        d = event.to_dict()
        assert d["type"] == "scan_completed"
        assert d["score"] == 75.0
        assert d["level"] == "medium"

    def test_to_email_text(self):
        event = AlertEvent(
            event_type="scan_completed",
            project_name="test",
            overall_score=90.0,
            overall_level="critical",
            total_findings=10,
            critical_count=2,
            high_count=3,
        )
        text = event.to_email_text()
        assert "test" in text
        assert "90.0" in text
        assert "critical" in text
        assert "2" in text


class TestEmailNotifier:
    """邮件通知器测试。"""

    def test_not_configured_by_default(self):
        notifier = EmailNotifier()
        assert notifier.is_configured() is False

    def test_send_alert_when_not_configured(self):
        notifier = EmailNotifier()
        event = AlertEvent(
            event_type="scan_completed",
            project_name="test",
            overall_score=50.0,
            overall_level="medium",
            total_findings=0,
        )
        assert notifier.send_alert(event) is False


class TestWebhookNotifier:
    """Webhook 通知器测试。"""

    def test_not_configured(self):
        notifier = WebhookNotifier()
        assert notifier.is_configured() is False

    def test_send_event_when_not_configured(self):
        notifier = WebhookNotifier()
        event = AlertEvent(
            event_type="scan_completed",
            project_name="test",
            overall_score=50.0,
            overall_level="medium",
            total_findings=0,
        )
        result = notifier.send_event(event)
        assert result is False


class TestAlertManager:
    """告警管理器测试。"""

    def test_default_no_channels(self):
        mgr = AlertManager()
        assert repr(mgr) == "AlertManager(通道=[])"

    def test_configure_email(self):
        mgr = AlertManager()
        mgr.configure_email(
            smtp_host="smtp.example.com",
            smtp_user="user@example.com",
            to_addrs=["test@example.com"],
        )
        assert mgr.email.is_configured()
        assert "邮件" in repr(mgr)

    def test_configure_webhook(self):
        mgr = AlertManager()
        mgr.configure_webhook(url="https://hooks.example.com/alert")
        assert mgr.webhook.is_configured()
        assert "Webhook" in repr(mgr)
