"""许可证合规分析规则。

根据许可证数据库（license_db.json）检查组件使用的许可证
是否合规，识别 forbidden（禁止）、restrictive（限制性）
和 unknown（未知）许可证。
"""

import logging
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)

# 严重等级映射
SEVERITY_MAP: dict[str, str] = {
    "forbidden": "high",
    "restrictive": "medium",
    "permissive": "info",
}

# 推荐建议
RECOMMENDATIONS: dict[str, str] = {
    "forbidden": (
        "该许可证禁止用于商业用途，建议替换为其他许可证的替代组件"
    ),
    "restrictive": (
        "该许可证要求开源衍生代码，请评估是否与项目许可证兼容"
    ),
    "unknown": "建议咨询法务团队确认许可证合规性",
}


class LicenseCheckRule(BaseRule):
    """许可证合规分析规则。

    根据 SPDX ID 在许可证数据库中查找组件许可证信息，
    按分类（forbidden/restrictive/permissive/unknown）生成相应 Finding。
    """

    rule_id = "LICENSE_CHECK_001"
    rule_name = "许可证合规分析"
    category = "license"
    priority = 50

    def __init__(self, license_db_path: str = ""):
        """初始化 LicenseCheckRule。

        Args:
            license_db_path: 许可证数据库 JSON 文件路径
        """
        self.license_db_path = license_db_path
        self._license_db: list[dict[str, Any]] | None = None

    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """检测组件许可证合规性。

        Args:
            component: 待分析的组件
            context: 分析上下文

        Returns:
            检测到的 Finding 列表
        """
        findings: list[Finding] = []
        license_db = self._load_license_db()

        spdx_id = component.license_spdx_id or ""

        if not spdx_id:
            # 无许可证信息
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    category=self.category,
                    severity="info",
                    description=(
                        f"组件 {component.name} 未声明许可证信息"
                    ),
                    recommendation="请确认组件的许可证信息并更新",
                    extra_data={
                        "spdx_id": "",
                        "license_name": "",
                        "category": "unknown",
                        "restrictions": [],
                    },
                    component_name=component.name,
                    component_version=component.version,
                )
            )
            return findings

        # 在数据库中查找许可证
        license_info = self._find_license(spdx_id)

        if license_info is None:
            # 未知许可证
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    category=self.category,
                    severity="info",
                    description=(
                        f"组件 {component.name} 使用了未知许可证 "
                        f"'{spdx_id}'，建议人工审核"
                    ),
                    recommendation=RECOMMENDATIONS["unknown"],
                    extra_data={
                        "spdx_id": spdx_id,
                        "license_name": "",
                        "category": "unknown",
                        "restrictions": [],
                    },
                    component_name=component.name,
                    component_version=component.version,
                )
            )
            return findings

        license_category = license_info.get("category", "unknown")
        license_name = license_info.get("name", "")

        # permissive 类别不产生 Finding
        if license_category == "permissive":
            return findings

        severity = SEVERITY_MAP.get(license_category, "info")
        restrictions = license_info.get("restrictions", [])

        description = self._build_description(
            component.name, spdx_id, license_name, license_category, restrictions
        )

        findings.append(
            Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                category=self.category,
                severity=severity,
                description=description,
                recommendation=RECOMMENDATIONS.get(
                    license_category, RECOMMENDATIONS["unknown"]
                ),
                extra_data={
                    "spdx_id": spdx_id,
                    "license_name": license_name,
                    "category": license_category,
                    "restrictions": restrictions,
                },
                component_name=component.name,
                component_version=component.version,
            )
        )

        return findings

    def _load_license_db(self) -> list[dict[str, Any]]:
        """加载许可证数据库 JSON 文件。

        Returns:
            许可证数据库条目列表
        """
        return self._load_json_db(
            "_license_db", self.license_db_path, self, "许可证数据库"
        )

    def _find_license(
        self, spdx_id: str
    ) -> dict[str, Any] | None:
        """在许可证数据库中查找 SPDX ID 对应的许可证。

        Args:
            spdx_id: 许可证 SPDX ID

        Returns:
            许可证信息字典，未找到返回 None
        """
        for entry in self._license_db or []:
            if entry.get("spdx_id", "").lower() == spdx_id.lower():
                return entry
        return None

    def _build_description(
        self,
        component_name: str,
        spdx_id: str,
        license_name: str,
        category: str,
        restrictions: list[str],
    ) -> str:
        """构建许可证合规性描述信息。

        Args:
            component_name: 组件名
            spdx_id: 许可证 SPDX ID
            license_name: 许可证名称
            category: 许可证类别
            restrictions: 限制条件列表

        Returns:
            描述字符串
        """
        base = f"组件 {component_name} 使用了 {license_name} ({spdx_id})"

        if category == "forbidden":
            return f"{base}，该许可证禁止用于商业用途"
        elif category == "restrictive":
            restrictions_str = "、".join(restrictions) if restrictions else "需开源衍生代码"
            return f"{base}，{restrictions_str}"
        return f"{base}，类别: {category}"
