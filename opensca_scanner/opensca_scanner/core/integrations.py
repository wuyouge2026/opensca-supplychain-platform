"""外部系统对接模块。

支持：
1. Jira — 自动创建 issue
2. 禅道 — 自动创建 bug
3. 通用 Webhook — 自定义回调
"""

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# Jira 对接
# ─────────────────────────────────────────────

class JiraClient:
    """Jira 问题创建客户端。

    将高危/严重扫描发现自动创建为 Jira Issue。

    环境变量:
        JIRA_URL: Jira 服务器地址
        JIRA_USER: 用户名
        JIRA_TOKEN: API Token 或密码
        JIRA_PROJECT: 默认项目 Key
    """

    def __init__(
        self,
        url: str = "",
        username: str = "",
        token: str = "",
        project_key: str = "",
    ):
        import os
        self.url = url or os.environ.get("JIRA_URL", "")
        self.username = username or os.environ.get("JIRA_USER", "")
        self.token = token or os.environ.get("JIRA_TOKEN", "")
        self.project_key = project_key or os.environ.get("JIRA_PROJECT", "")

    def is_configured(self) -> bool:
        return bool(self.url and self.username and self.token and self.project_key)

    def create_issue(
        self,
        summary: str,
        description: str,
        priority: str = "Medium",
        issue_type: str = "Bug",
        labels: list[str] | None = None,
    ) -> dict[str, Any] | None:
        """在 Jira 中创建 Issue。

        Args:
            summary: 问题标题
            description: 问题描述
            priority: 优先级（Highest/High/Medium/Low/Lowest）
            issue_type: 问题类型（Bug/Task/Story）
            labels: 标签列表

        Returns:
            Jira 响应或 None
        """
        if not self.is_configured():
            logger.warning("Jira 未配置，跳过创建 issue")
            return None

        # 优先级映射
        priority_map = {
            "critical": "Highest",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Lowest",
        }
        jira_priority = priority_map.get(priority.lower(), "Medium")

        # 构建请求体
        body = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": summary[:255],
                "description": description,
                "issuetype": {"name": issue_type},
                "priority": {"name": jira_priority},
            }
        }
        if labels:
            body["fields"]["labels"] = labels

        try:
            import requests
            from requests.auth import HTTPBasicAuth

            url = f"{self.url.rstrip('/')}/rest/api/2/issue"
            resp = requests.post(
                url,
                json=body,
                auth=HTTPBasicAuth(self.username, self.token),
                headers={"Content-Type": "application/json"},
                timeout=30,
            )
            resp.raise_for_status()
            result = resp.json()
            logger.info(f"Jira Issue 已创建: {result.get('key', '')}")
            return result
        except ImportError:
            logger.warning("需要安装 requests 库: pip install requests")
            return None
        except Exception as e:
            logger.error(f"Jira 创建 issue 失败: {e}")
            return None

    def create_security_issue(
        self,
        component_name: str,
        component_version: str,
        severity: str,
        description: str,
        recommendation: str,
        cve_id: str = "",
        scan_id: str = "",
    ) -> dict[str, Any] | None:
        """创建安全漏洞 Issue。

        Args:
            component_name: 组件名
            component_version: 版本
            severity: 严重级别
            description: 描述
            recommendation: 修复建议
            cve_id: CVE ID（可选）
            scan_id: 扫描 ID（可选）

        Returns:
            Jira 响应
        """
        summary = f"[OpenSCA] {component_name}@{component_version} - {description[:80]}"

        desc_lines = [
            f"*组件*：{component_name}",
            f"*版本*：{component_version}",
            f"*严重级别*：{severity}",
            f"*描述*：{description}",
        ]
        if cve_id:
            desc_lines.append(f"*CVE ID*：{cve_id}")
        if recommendation:
            desc_lines.append(f"*修复建议*：{recommendation}")
        if scan_id:
            desc_lines.append(f"*扫描 ID*：{scan_id}")

        desc_lines.append("")
        desc_lines.append("_由 OpenSCA Scanner 自动创建_")

        return self.create_issue(
            summary=summary,
            description="\n".join(desc_lines),
            priority=severity,
            labels=["security", "opensca"],
        )


# ─────────────────────────────────────────────
# 禅道对接
# ─────────────────────────────────────────────

class ZentaoClient:
    """禅道 Bug 创建客户端。

    环境变量:
        ZENTAO_URL: 禅道服务器地址
        ZENTAO_USER: 用户名
        ZENTAO_PASS: 密码
        ZENTAO_PRODUCT: 产品 ID
    """

    def __init__(
        self,
        url: str = "",
        username: str = "",
        password: str = "",
        product_id: int = 1,
    ):
        import os
        self.url = url or os.environ.get("ZENTAO_URL", "")
        self.username = username or os.environ.get("ZENTAO_USER", "")
        self.password = password or os.environ.get("ZENTAO_PASS", "")
        self.product_id = product_id or int(os.environ.get("ZENTAO_PRODUCT", "1"))

    def is_configured(self) -> bool:
        return bool(self.url and self.username and self.password)


# ─────────────────────────────────────────────
# Webhook 推送器
# ─────────────────────────────────────────────

class FindingWebhookPusher:
    """将扫描发现推送到外部系统。

    支持格式：
    - JSON（通用）
    - Jira 兼容格式
    - 自定义模板
    """

    def __init__(
        self,
        webhook_url: str = "",
        format: str = "json",
        custom_template: str | None = None,
    ):
        self.webhook_url = webhook_url
        self.format = format
        self.custom_template = custom_template

    def is_configured(self) -> bool:
        return bool(self.webhook_url)

    def push_findings(
        self,
        findings: list,
        project_name: str = "",
    ) -> dict[str, Any]:
        """推送发现到 Webhook。

        Args:
            findings: Finding 列表
            project_name: 项目名

        Returns:
            推送结果
        """
        if not self.is_configured():
            return {"success": False, "message": "Webhook 未配置"}

        # 构建 payload
        payload = {
            "event": "scan_findings",
            "project": project_name,
            "timestamp": __import__("datetime").datetime.now().isoformat(),
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "component": f"{f.component_name}@{f.component_version}",
                    "description": f.description,
                    "recommendation": f.recommendation,
                    "status": getattr(f, "status", "open"),
                }
                for f in findings
            ],
        }

        try:
            import requests
            resp = requests.post(
                self.webhook_url,
                json=payload,
                timeout=15,
            )
            resp.raise_for_status()
            logger.info(f"Webhook 推送成功: {len(findings)} 条发现")
            return {"success": True, "count": len(findings)}
        except ImportError:
            logger.warning("需要安装 requests 库: pip install requests")
            return {"success": False, "message": "requests 库缺失"}
        except Exception as e:
            logger.error(f"Webhook 推送失败: {e}")
            return {"success": False, "message": str(e)}
