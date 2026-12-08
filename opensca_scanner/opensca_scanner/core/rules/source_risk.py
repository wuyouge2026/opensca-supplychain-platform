"""来源风险检测规则。

根据来源风险域名列表（source_risk_domains.json）检测组件来源
是否存在风险，支持 glob-style 通配符域名匹配。
"""

import logging
from fnmatch import fnmatch
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)


class SourceRiskRule(BaseRule):
    """来源风险检测规则。

    从组件的 purl 或 raw_metadata 中提取来源 URL，
    与风险域名列表进行通配符匹配，检测不可信来源。
    """

    rule_id = "SOURCE_RISK_001"
    rule_name = "来源风险检测"
    category = "source_risk"
    priority = 30

    def __init__(self, domain_list_path: str = ""):
        """初始化 SourceRiskRule。

        Args:
            domain_list_path: 来源风险域名 JSON 文件路径
        """
        self.domain_list_path = domain_list_path
        self._domain_list: list[dict[str, Any]] | None = None

    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """检测组件来源是否存在风险。

        从 purl qualifiers、raw_metadata 或 context 中提取来源 URL，
        与域名列表进行匹配。

        Args:
            component: 待分析的组件
            context: 分析上下文

        Returns:
            匹配到的 Finding 列表
        """
        findings: list[Finding] = []
        domain_list = self._load_domain_list()

        if not domain_list:
            logger.warning("来源风险域名列表为空或加载失败，跳过检测")
            return findings

        # 提取来源 URL
        source_url = self._extract_source_url(component, context)

        if not source_url:
            # 无法判断来源，产生 info 级别 Finding
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    category=self.category,
                    severity="info",
                    description=(
                        f"组件 {component.name} 来源未知，建议人工审核"
                    ),
                    recommendation=(
                        f"请确认组件 {component.name} 的下载来源是否可信"
                    ),
                    extra_data={
                        "source_url": "",
                        "match_domain": "",
                        "match_type": "unknown",
                    },
                    component_name=component.name,
                    component_version=component.version,
                )
            )
            return findings

        for entry in domain_list:
            domain_pattern = entry["domain"]
            entry_type = entry.get("type", "")

            if self._match_domain(source_url, domain_pattern):
                # safe 类型的域名跳过，不产生 Finding
                if entry_type == "safe":
                    continue

                severity = entry.get("severity", "info")
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        category=self.category,
                        severity=severity,
                        description=(
                            f"组件 {component.name} 来源域名 "
                            f"'{source_url}' 匹配风险规则: "
                            f"{entry.get('description', '')}"
                        ),
                        recommendation=(
                            f"建议从官方源获取组件 {component.name}，"
                            f"当前来源可能存在安全风险"
                        ),
                        extra_data={
                            "source_url": source_url,
                            "match_domain": domain_pattern,
                            "match_type": entry_type,
                        },
                        component_name=component.name,
                        component_version=component.version,
                    )
                )

        return findings

    def _load_domain_list(self) -> list[dict[str, Any]]:
        """加载来源风险域名 JSON 文件。

        Returns:
            域名列表条目
        """
        return self._load_json_db(
            "_domain_list", self.domain_list_path, self, "来源风险域名列表"
        )

    def _extract_source_url(
        self, component: Component, context: dict[str, Any]
    ) -> str:
        """从组件配置中提取来源 URL。

        依次尝试从 purl qualifiers、raw_metadata、context 中提取。

        Args:
            component: 组件对象
            context: 分析上下文

        Returns:
            来源 URL 字符串，未找到则返回空字符串
        """
        # 尝试从 purl qualifiers 中提取 repository_url
        if component.purl:
            try:
                purl = component.purl
                if "?" in purl:
                    qualifiers_str = purl.split("?", 1)[1]
                    for part in qualifiers_str.split("&"):
                        if "=" in part:
                            key, value = part.split("=", 1)
                            if key in ("repository_url", "download_url", "vcs_url"):
                                return value
            except Exception as exc:
                logger.debug("purl 解析仓库地址失败: %s", exc)

        # 尝试从 raw_metadata 中提取
        if component.raw_metadata:
            for key in ("repository_url", "download_url", "source_url", "url"):
                value = component.raw_metadata.get(key, "")
                if value:
                    return value

        # 尝试从 context 的 potential_sources 中提取
        potential_sources = context.get("potential_sources", {})
        comp_name = component.name
        if isinstance(potential_sources, dict) and comp_name in potential_sources:
            return potential_sources[comp_name]

        return ""

    def _match_domain(self, url: str, pattern: str) -> bool:
        """使用通配符匹配域名。

        支持 glob-style 通配符匹配（如 *.untrusted-source.com），
        也支持精确域名匹配。

        Args:
            url: 来源 URL
            pattern: 域名匹配模式

        Returns:
            是否匹配
        """
        # 从 URL 中提取域名部分
        domain = url.lower()

        # 去除协议部分
        for prefix in ("https://", "http://", "git://", "ssh://"):
            if domain.startswith(prefix):
                domain = domain[len(prefix) :]
                break

        # 去除路径部分（仅保留域名）
        if "/" in domain:
            domain = domain.split("/", 1)[0]

        # 去除端口号
        if ":" in domain:
            domain = domain.split(":", 1)[0]

        pattern_lower = pattern.lower()

        # 使用 fnmatch 进行通配符匹配
        return fnmatch(domain, pattern_lower) or fnmatch(url.lower(), pattern_lower)
