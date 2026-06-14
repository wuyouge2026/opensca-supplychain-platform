"""告警推送系统。

支持：
1. 邮件告警 — SMTP 发送
2. WebSocket 实时通知 — 扫描完成后推送
3. Webhook — 通用 HTTP 回调

所有功能均可通过 CLI 参数控制。
"""

import json
import logging
import smtplib
import threading
from email.header import Header
from email.mime.text import MIMEText
from typing import Any

try:
    import websockets  # noqa: F401
    HAS_WEBSOCKETS = True
except ImportError:
    HAS_WEBSOCKETS = False

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# 通知数据结构
# ─────────────────────────────────────────────

class AlertEvent:
    """告警事件。"""

    def __init__(
        self,
        event_type: str,
        project_name: str,
        overall_score: float,
        overall_level: str,
        total_findings: int,
        critical_count: int = 0,
        high_count: int = 0,
        scan_id: str = "",
        report_url: str = "",
        **extra,
    ):
        self.event_type = event_type
        self.project_name = project_name
        self.overall_score = overall_score
        self.overall_level = overall_level
        self.total_findings = total_findings
        self.critical_count = critical_count
        self.high_count = high_count
        self.scan_id = scan_id
        self.report_url = report_url
        self.extra = extra

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.event_type,
            "project": self.project_name,
            "score": self.overall_score,
            "level": self.overall_level,
            "findings": self.total_findings,
            "critical": self.critical_count,
            "high": self.high_count,
            "scan_id": self.scan_id,
            "report_url": self.report_url,
            **self.extra,
        }

    def to_email_text(self) -> str:
        lines = [
            f"项目：{self.project_name}",
            f"综合评分：{self.overall_score:.1f}/100（{self.overall_level}）",
            f"风险发现数：{self.total_findings}",
            f"严重发现：{self.critical_count}",
            f"高危发现：{self.high_count}",
        ]
        if self.report_url:
            lines.append(f"报告链接：{self.report_url}")
        return "\n".join(lines)


# ─────────────────────────────────────────────
# 邮件告警
# ─────────────────────────────────────────────

class EmailNotifier:
    """邮件告警推送。"""

    def __init__(
        self,
        smtp_host: str = "",
        smtp_port: int = 587,
        smtp_user: str = "",
        smtp_password: str = "",
        from_addr: str = "",
        to_addrs: list[str] | None = None,
        use_tls: bool = True,
    ):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.smtp_user = smtp_user
        self.smtp_password = smtp_password
        self.from_addr = from_addr or smtp_user
        self.to_addrs = to_addrs or []
        self.use_tls = use_tls

    def is_configured(self) -> bool:
        return bool(self.smtp_host and self.smtp_user and self.to_addrs)

    def send_alert(self, event: AlertEvent) -> bool:
        """发送告警邮件。

        Args:
            event: 告警事件

        Returns:
            True 发送成功
        """
        if not self.is_configured():
            logger.warning("邮件未配置，跳过告警")
            return False

        subject = f"[OpenSCA] {event.project_name} 扫描完成 - {event.overall_level}"
        body = event.to_email_text()

        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = Header(subject, "utf-8")
        msg["From"] = self.from_addr
        msg["To"] = ", ".join(self.to_addrs)

        try:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as server:
                if self.use_tls:
                    server.starttls()
                if self.smtp_user:
                    server.login(self.smtp_user, self.smtp_password)
                server.sendmail(self.from_addr, self.to_addrs, msg.as_string())
            logger.info(f"告警邮件已发送到 {self.to_addrs}")
            return True
        except Exception as e:
            logger.error(f"邮件发送失败: {e}")
            return False


# ─────────────────────────────────────────────
# WebSocket 实时通知
# ─────────────────────────────────────────────

class WebSocketNotifier:
    """WebSocket 实时推送通知。

    通过 WebSocket 将扫描完成事件实时推送到已连接的客户端。
    """

    def __init__(self):
        self._clients: set = set()
        self._lock = threading.Lock()

    def register(self, websocket) -> None:
        """注册 WebSocket 客户端。"""
        with self._lock:
            self._clients.add(websocket)

    def unregister(self, websocket) -> None:
        """注销 WebSocket 客户端。"""
        with self._lock:
            self._clients.discard(websocket)

    async def broadcast(self, event: AlertEvent) -> int:
        """广播事件到所有已连接客户端。

        Args:
            event: 告警事件

        Returns:
            成功推送的客户端数
        """
        if not HAS_WEBSOCKETS:
            return 0

        message = json.dumps(event.to_dict(), ensure_ascii=False)
        count = 0
        with self._lock:
            clients = list(self._clients)

        for ws in clients:
            try:
                await ws.send(message)
                count += 1
            except Exception as e:
                logger.debug(f"WebSocket 推送失败: {e}")
                self.unregister(ws)

        return count


# ─────────────────────────────────────────────
# Webhook 回调
# ─────────────────────────────────────────────

class WebhookNotifier:
    """Webhook 回调通知。

    将扫描结果通过 HTTP POST 推送到配置的 URL。
    """

    def __init__(self, webhook_url: str = "", headers: dict[str, str] | None = None):
        self.webhook_url = webhook_url
        self.headers = headers or {"Content-Type": "application/json"}

    def is_configured(self) -> bool:
        return bool(self.webhook_url)

    def send_event(self, event: AlertEvent) -> bool:
        """发送 Webhook 事件。

        Args:
            event: 告警事件

        Returns:
            True 发送成功
        """
        if not self.is_configured():
            return False

        try:
            import requests
            resp = requests.post(
                self.webhook_url,
                json=event.to_dict(),
                headers=self.headers,
                timeout=10,
            )
            resp.raise_for_status()
            logger.info(f"Webhook 已发送到 {self.webhook_url}")
            return True
        except ImportError:
            logger.warning("需要安装 requests 库才能使用 webhook: pip install requests")
            return False
        except Exception as e:
            logger.error(f"Webhook 发送失败: {e}")
            return False


# ─────────────────────────────────────────────
# 统一告警管理器
# ─────────────────────────────────────────────

class AlertManager:
    """统一告警管理器。

    整合邮件 + WebSocket + Webhook，提供统一的告警接口。
    """

    def __init__(self):
        self.email = EmailNotifier()
        self.websocket = WebSocketNotifier()
        self.webhook = WebhookNotifier()

    def configure_email(
        self,
        smtp_host: str = "",
        smtp_port: int = 587,
        smtp_user: str = "",
        smtp_password: str = "",
        from_addr: str = "",
        to_addrs: list[str] | None = None,
    ):
        """配置邮件通知。"""
        self.email = EmailNotifier(
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            smtp_user=smtp_user,
            smtp_password=smtp_password,
            from_addr=from_addr,
            to_addrs=to_addrs,
        )

    def configure_webhook(self, url: str = "", headers: dict | None = None):
        """配置 Webhook。"""
        self.webhook = WebhookNotifier(webhook_url=url, headers=headers)

    def send_scan_alert(
        self,
        project_name: str,
        overall_score: float,
        overall_level: str,
        all_findings: list,
        scan_id: str = "",
        report_url: str = "",
    ) -> dict[str, bool]:
        """发送扫描完成告警到所有已配置通道。

        Args:
            project_name: 项目名
            overall_score: 综合评分
            overall_level: 风险等级
            all_findings: 所有发现列表
            scan_id: 扫描 ID
            report_url: 报告 URL

        Returns:
            {通道名: 是否成功} 字典
        """
        # 统计严重/高危数
        critical_count = sum(
            1 for f in all_findings if getattr(f, "severity", "") == "critical"
        )
        high_count = sum(
            1 for f in all_findings if getattr(f, "severity", "") == "high"
        )

        event = AlertEvent(
            event_type="scan_completed",
            project_name=project_name,
            overall_score=overall_score,
            overall_level=overall_level,
            total_findings=len(all_findings),
            critical_count=critical_count,
            high_count=high_count,
            scan_id=scan_id,
            report_url=report_url,
        )

        results = {}

        # 邮件
        results["email"] = self.email.send_alert(event)

        # Webhook
        results["webhook"] = self.webhook.send_event(event)

        return results

    async def send_scan_alert_async(
        self,
        project_name: str,
        overall_score: float,
        overall_level: str,
        all_findings: list,
        scan_id: str = "",
        report_url: str = "",
    ) -> dict[str, bool]:
        """异步发送扫描告警（含 WebSocket）。"""
        # 同步通道
        results = self.send_scan_alert(
            project_name=project_name,
            overall_score=overall_score,
            overall_level=overall_level,
            all_findings=all_findings,
            scan_id=scan_id,
            report_url=report_url,
        )

        count = self.websocket.broadcast(
            AlertEvent(
                event_type="scan_completed",
                project_name=project_name,
                overall_score=overall_score,
                overall_level=overall_level,
                total_findings=len(all_findings),
                scan_id=scan_id,
                report_url=report_url,
            )
        )
        results["websocket"] = count > 0

        return results

    def __repr__(self) -> str:
        channels = []
        if self.email.is_configured():
            channels.append("邮件")
        if self.webhook.is_configured():
            channels.append("Webhook")
        return f"AlertManager(通道={channels})"
