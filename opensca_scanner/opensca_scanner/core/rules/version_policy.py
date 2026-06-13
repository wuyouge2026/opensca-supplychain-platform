"""版本策略检测规则。

检测组件是否使用了有风险的版本策略，包括：
- 未固定版本（使用通配符或范围操作符）
- 预发布版本（包含 alpha、beta、rc、snapshot 等关键词）
"""

import logging
import re
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)


class VersionPolicyRule(BaseRule):
    """版本策略检测规则。

    检查组件版本字符串是否存在未固定版本（通配符/范围操作符）
    或使用了预发布版本。
    """

    rule_id = "VERSION_POLICY_001"
    rule_name = "版本策略检测"
    category = "version_policy"
    priority = 40

    # 通配符和范围操作符模式
    # 匹配 *、版本段中的 x/X（如 1.x、x.0.0）、以及 ^, ~, >=, <= 等
    UNPINNED_PATTERN = re.compile(r"\*|(?:^|[.\-])[xX](?:$|[.\-])|[\^~><]|>=|<=|!=|===")

    # 预发布版本关键词模式
    PRERELEASE_PATTERN = re.compile(
        r"alpha|beta|rc|snapshot|SNAPSHOT|pre\.|\.pre|dev|test",
        re.IGNORECASE,
    )

    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """检测组件版本策略风险。

        两个检测维度：
        1. 未固定版本（通配符/范围操作符）
        2. 预发布版本

        Args:
            component: 待分析的组件
            context: 分析上下文

        Returns:
            检测到的 Finding 列表
        """
        findings: list[Finding] = []
        version = component.version or ""

        if not version:
            return findings

        # 检测1：未固定版本
        if self._is_unpinned_version(version):
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    category=self.category,
                    severity="medium",
                    description=(
                        f"组件 {component.name} "
                        f"使用了非固定版本 '{version}'"
                    ),
                    recommendation=(
                        "建议锁定具体版本号以避免意外引入"
                        "不兼容变更或恶意版本"
                    ),
                    extra_data={
                        "policy_type": "unpinned",
                        "version": version,
                    },
                    component_name=component.name,
                    component_version=version,
                )
            )

        # 检测2：预发布版本
        if self._is_prerelease_version(version):
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    category=self.category,
                    severity="low",
                    description=(
                        f"组件 {component.name} "
                        f"使用了预发布版本 '{version}'"
                    ),
                    recommendation=(
                        "建议使用正式发布版本以确保稳定性和安全性"
                    ),
                    extra_data={
                        "policy_type": "prerelease",
                        "version": version,
                    },
                    component_name=component.name,
                    component_version=version,
                )
            )

        return findings

    def _is_unpinned_version(self, version: str) -> bool:
        """检查版本是否未固定（包含通配符或范围操作符）。

        Args:
            version: 版本字符串

        Returns:
            如果是未固定版本返回 True
        """
        return bool(self.UNPINNED_PATTERN.search(version))

    def _is_prerelease_version(self, version: str) -> bool:
        """检查版本是否为预发布版本。

        Args:
            version: 版本字符串

        Returns:
            如果是预发布版本返回 True
        """
        return bool(self.PRERELEASE_PATTERN.search(version))
