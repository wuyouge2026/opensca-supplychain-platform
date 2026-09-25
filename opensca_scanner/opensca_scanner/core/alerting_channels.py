"""IM 告警渠道适配器：企业微信 / 钉钉 / 飞书 / Slack / Teams。

**为什么要单独一个模块**：`alerting.py` 的 Email / WebSocket / Webhook 是"传输"层；
这里是"渠道格式"层 —— 每个 IM 的 payload 结构与签名规则都不同，混进去会让 `alerting.py` 迅速膨胀。
另外，钉钉/飞书的推送逻辑此前**只存在于** `core/intel/intel_collector.py` 的漏洞情报路径，
扫描告警完全用不到；本模块补齐扫描告警可用的渠道，并沿用既有约定：
**推送失败只告警、绝不影响主流程**。

日志安全：IM webhook 的 token 通常在 URL 路径或查询串里，因此日志只打印 `scheme://host`。
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from opensca_scanner.core.alerting import AlertEvent

logger = logging.getLogger(__name__)

_TIMEOUT_SECONDS = 10


def _safe_label(url: str) -> str:
    """日志用的安全标签：只留 scheme+host（webhook token 不能落日志）。"""
    try:
        parsed = urlparse(url or "")
    except ValueError:
        return "(invalid-url)"
    return f"{parsed.scheme}://{parsed.hostname}" if parsed.hostname else "(invalid-url)"


def _post_json(url: str, payload: dict[str, Any]) -> bool:
    """POST JSON；失败返回 False（调用方据此记日志，不抛给主流程）。"""
    if not url:
        return False
    try:
        import httpx

        resp = httpx.post(url, json=payload, timeout=_TIMEOUT_SECONDS)
        if resp.status_code >= 400:
            logger.warning(
                "告警推送失败 %s: HTTP %s %s", _safe_label(url), resp.status_code, resp.text[:200]
            )
            return False
        return True
    except Exception as exc:  # noqa: BLE001 - 推送失败不能影响扫描主流程
        logger.warning("告警推送异常 %s: %s", _safe_label(url), exc)
        return False


def _markdown_text(event: AlertEvent) -> str:
    lines = [
        f"**OpenSCA 扫描告警：{event.overall_level}**",
        f"> 项目：{event.project_name}",
        f"> 综合评分：{event.overall_score:.1f}/100",
        f"> 风险发现：{event.total_findings}（严重 {event.critical_count} / 高危 {event.high_count}）",
    ]
    if event.scan_id:
        lines.append(f"> 扫描：#{event.scan_id}")
    if event.report_url:
        lines.append(f"> [查看报告]({event.report_url})")
    return "\n".join(lines)


def _plain_text(event: AlertEvent) -> str:
    parts = [
        f"OpenSCA 扫描告警：{event.overall_level}",
        f"项目：{event.project_name}",
        f"综合评分：{event.overall_score:.1f}/100",
        f"风险发现：{event.total_findings}（严重 {event.critical_count} / 高危 {event.high_count}）",
    ]
    if event.scan_id:
        parts.append(f"扫描：#{event.scan_id}")
    if event.report_url:
        parts.append(f"报告：{event.report_url}")
    return "\n".join(parts)


class _WebhookChannel:
    """渠道基类：只做「是否配置 / 怎么发」，payload 由子类给。"""

    channel = ""

    def __init__(self, webhook_url: str = ""):
        self.webhook_url = webhook_url

    def is_configured(self) -> bool:
        return bool(self.webhook_url)

    def build_payload(self, event: AlertEvent) -> dict[str, Any]:
        raise NotImplementedError

    def send_event(self, event: AlertEvent) -> bool:
        """发送一次告警；未配置返回 False（调用方据此跳过，不报错）。"""
        if not self.is_configured():
            return False
        return _post_json(self.webhook_url, self.build_payload(event))

    # 与 EmailNotifier 的命名对齐，便于调用方统一遍历
    def send_alert(self, event: AlertEvent) -> bool:
        return self.send_event(event)


class WeComNotifier(_WebhookChannel):
    """企业微信群机器人（markdown 消息）。"""

    channel = "wecom"

    def build_payload(self, event: AlertEvent) -> dict[str, Any]:
        return {"msgtype": "markdown", "markdown": {"content": _markdown_text(event)}}


class DingTalkNotifier(_WebhookChannel):
    """钉钉群机器人（markdown 消息）。"""

    channel = "dingtalk"

    def build_payload(self, event: AlertEvent) -> dict[str, Any]:
        return {"msgtype": "markdown", "markdown": {"title": "OpenSCA 扫描告警", "text": _markdown_text(event)}}


class FeishuNotifier(_WebhookChannel):
    """飞书自定义机器人（interactive/post 的简化形态：文本消息）。"""

    channel = "feishu"

    def build_payload(self, event: AlertEvent) -> dict[str, Any]:
        return {"msg_type": "text", "content": {"text": _plain_text(event)}}


class SlackNotifier(_WebhookChannel):
    """Slack Incoming Webhook。"""

    channel = "slack"

    def build_payload(self, event: AlertEvent) -> dict[str, Any]:
        return {"text": _plain_text(event)}


class TeamsNotifier(_WebhookChannel):
    """Microsoft Teams Incoming Webhook（MessageCard）。

    说明：Teams 正在推 Workflows/Adaptive Card 形态，MessageCard 仍是兼容面最广的写法；
    若目标租户已停用 MessageCard，需替换为 Adaptive Card（本模块留口子，不预先实现）。
    """

    channel = "teams"

    def build_payload(self, event: AlertEvent) -> dict[str, Any]:
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": f"OpenSCA 扫描告警：{event.overall_level}",
            "title": f"OpenSCA 扫描告警：{event.overall_level}",
            "text": _plain_text(event).replace("\n", "  \n"),
        }


CHANNELS: dict[str, type[_WebhookChannel]] = {
    "wecom": WeComNotifier,
    "dingtalk": DingTalkNotifier,
    "feishu": FeishuNotifier,
    "slack": SlackNotifier,
    "teams": TeamsNotifier,
}


def build_notifiers(urls: dict[str, str]) -> list[_WebhookChannel]:
    """按「渠道名 → webhook URL」构建通知器；未配置或渠道名未知的会被忽略。

    Args:
        urls: 形如 ``{"wecom": "https://qyapi.weixin.qq.com/...", "slack": "..."}``

    Returns:
        已配置的通知器列表（保持 ``CHANNELS`` 的稳定顺序）
    """
    notifiers: list[_WebhookChannel] = []
    for name, cls in CHANNELS.items():
        url = (urls or {}).get(name) or ""
        if url.strip():
            notifiers.append(cls(url.strip()))
        elif name in (urls or {}):
            logger.debug("渠道 %s 已声明但 URL 为空，跳过", name)
    return notifiers
