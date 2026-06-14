"""多许可证兼容性检测规则。

检测项目中多个组件使用的许可证之间是否存在兼容性冲突。
基于 SPDX 许可证兼容性矩阵，识别不兼容的许可证组合。

支持的检测类型：
1. GPL 系与 Apache/MIT 等宽松许可证的组合
2. SSPL/AGPL 等限制性许可证与商业许可证的冲突
3. 同一项目中不兼容的许可证混合使用
4. Copyleft 传染性检测
"""

import logging
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# 许可证兼容性矩阵
# ─────────────────────────────────────────────
# 兼容性规则说明：
#   compatible: 可以共存
#   conditional: 有条件兼容（需要满足特定条件）
#   incompatible: 不兼容，不可共存
#   one_way: 单向兼容（A 兼容 B，但 B 不兼容 A）
#
# 键名使用 SPDX ID（小写）

_LICENSE_COMPAT_MATRIX: dict[str, dict[str, str]] = {
    # GPL 系列
    "gpl-3.0-only": {
        "gpl-3.0-only": "compatible",
        "gpl-2.0-only": "conditional",  # GPLv3 与 GPLv2 不直接兼容（除非明确声明）
        "gpl-2.0+": "incompatible",     # GPLv2 only 代码不能合并到 GPLv3 项目
        "agpl-3.0-only": "compatible",
        "lgpl-3.0-only": "compatible",
        "lgpl-2.1-only": "one_way",     # GPLv3 兼容 LGPLv2.1
        "apache-2.0": "incompatible",    # Apache 2.0 与 GPLv3 不兼容（旧版解释）
        "mit": "incompatible",           # MIT 与 GPL 不兼容（GPL 要求压倒性）
        "bsd-3-clause": "incompatible",
        "bsd-2-clause": "incompatible",
        "mpl-2.0": "incompatible",
        "epl-2.0": "incompatible",
        "sspl-1.0": "incompatible",     # SSPL 与任何 GPL 都不兼容
    },
    "gpl-2.0-only": {
        "gpl-2.0-only": "compatible",
        "gpl-3.0-only": "incompatible",  # GPLv2 不兼容 GPLv3
        "agpl-3.0-only": "incompatible",
        "lgpl-2.1-only": "compatible",
        "lgpl-3.0-only": "compatible",
        "apache-2.0": "incompatible",    # Apache 2.0 与 GPLv2 不兼容
        "mit": "compatible",             # GPLv2 与 MIT 单向兼容
        "bsd-3-clause": "compatible",
        "bsd-2-clause": "compatible",
        "mpl-2.0": "incompatible",
    },
    # AGPL 系列
    "agpl-3.0-only": {
        "agpl-3.0-only": "compatible",
        "gpl-3.0-only": "compatible",
        "gpl-2.0-only": "incompatible",
        "apache-2.0": "incompatible",
        "mit": "incompatible",
        "sspl-1.0": "incompatible",
    },
    # LGPL 系列
    "lgpl-2.1-only": {
        "lgpl-2.1-only": "compatible",
        "lgpl-3.0-only": "compatible",
        "gpl-2.0-only": "compatible",
        "gpl-3.0-only": "one_way",     # LGPLv2.1 兼容 GPLv3
        "mit": "compatible",
        "apache-2.0": "incompatible",
        "bsd-3-clause": "compatible",
        "bsd-2-clause": "compatible",
    },
    "lgpl-3.0-only": {
        "lgpl-3.0-only": "compatible",
        "lgpl-2.1-only": "compatible",
        "gpl-2.0-only": "compatible",
        "gpl-3.0-only": "compatible",
        "mit": "compatible",
        "apache-2.0": "incompatible",
        "bsd-3-clause": "compatible",
    },
    # 宽松许可证
    "apache-2.0": {
        "apache-2.0": "compatible",
        "mit": "compatible",
        "bsd-3-clause": "compatible",
        "bsd-2-clause": "compatible",
        "gpl-3.0-only": "incompatible",
        "gpl-2.0-only": "incompatible",
        "agpl-3.0-only": "incompatible",
        "lgpl-2.1-only": "one_way",    # Apache 2.0 → LGPLv2.1 单向
        "lgpl-3.0-only": "one_way",
        "mpl-2.0": "compatible",
        "epl-2.0": "incompatible",
        "sspl-1.0": "incompatible",
    },
    "mit": {
        "mit": "compatible",
        "apache-2.0": "compatible",
        "bsd-3-clause": "compatible",
        "bsd-2-clause": "compatible",
        "isc": "compatible",
        "unlicense": "compatible",
        "gpl-2.0-only": "compatible",
        "gpl-3.0-only": "compatible",   # MIT → GPL 单向: MIT 代码可以进入 GPL 项目
        "agpl-3.0-only": "compatible",
        "lgpl-2.1-only": "compatible",
        "lgpl-3.0-only": "compatible",
        "mpl-2.0": "compatible",
        "epl-2.0": "incompatible",
        "sspl-1.0": "incompatible",
    },
    "bsd-3-clause": {
        "bsd-3-clause": "compatible",
        "bsd-2-clause": "compatible",
        "mit": "compatible",
        "apache-2.0": "compatible",
        "isc": "compatible",
        "gpl-2.0-only": "compatible",
        "gpl-3.0-only": "compatible",
        "lgpl-2.1-only": "compatible",
    },
    "bsd-2-clause": {
        "bsd-2-clause": "compatible",
        "bsd-3-clause": "compatible",
        "mit": "compatible",
        "isc": "compatible",
        "gpl-2.0-only": "compatible",
        "gpl-3.0-only": "compatible",
    },
    # 其他常见许可证
    "mpl-2.0": {
        "mpl-2.0": "compatible",
        "gpl-2.0-only": "incompatible",
        "gpl-3.0-only": "compatible",
        "apache-2.0": "compatible",
        "mit": "compatible",
        "bsd-3-clause": "compatible",
    },
    "epl-2.0": {
        "epl-2.0": "compatible",
        "gpl-3.0-only": "incompatible",
        "apache-2.0": "incompatible",
        "mit": "incompatible",
    },
    "sspl-1.0": {
        "sspl-1.0": "compatible",
        "gpl-2.0-only": "incompatible",
        "gpl-3.0-only": "incompatible",
        "agpl-3.0-only": "incompatible",
        "apache-2.0": "incompatible",
        "mit": "incompatible",
        "bsd-3-clause": "incompatible",
    },
}

# 许可证类别分组（用于生成描述）
LICENSE_FAMILIES: dict[str, list[str]] = {
    "copyleft_strong": ["gpl-2.0-only", "gpl-2.0+", "gpl-3.0-only", "gpl-3.0+", "agpl-3.0-only", "sspl-1.0"],
    "copyleft_weak": ["lgpl-2.1-only", "lgpl-2.1+", "lgpl-3.0-only", "lgpl-3.0+", "mpl-2.0"],
    "permissive": ["mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc", "unlicense"],
    "commercial": ["epl-2.0", "bsl-1.0"],
}


def _normalize_spdx(spdx_id: str) -> str:
    """标准化 SPDX ID 用于矩阵查找。

    Args:
        spdx_id: 原始 SPDX ID

    Returns:
        标准化的 SPDX ID
    """
    spdx_id = spdx_id.strip().lower()
    # 处理变体：GPL-2.0, GPL-2.0-only, GPL-2.0+
    # 统一映射到矩阵中可用的键
    if spdx_id.startswith("gpl-2") and "+" in spdx_id:
        return "gpl-2.0+"
    if spdx_id.startswith("gpl-3") and "+" in spdx_id:
        return "gpl-3.0+"
    # "-only" 和 "-or-later" 映射到矩阵
    if spdx_id in _LICENSE_COMPAT_MATRIX:
        return spdx_id
    # 尝试去掉 "-only" 后缀的版本
    for key in _LICENSE_COMPAT_MATRIX:
        if spdx_id.startswith(key.rstrip("-only")) or key.startswith(spdx_id.split("-")[0]):
            return key
    return spdx_id


class LicenseCompatibilityRule(BaseRule):
    """多许可证兼容性检测规则。

    检查项目中所有组件的许可证组合，检测不兼容的配对。
    基于预定义的许可证兼容性矩阵。

    Attributes:
        rule_id: 规则 ID
        rule_name: 规则名称
        category: 规则分类
        priority: 优先级（低于 LicenseCheckRule）
    """

    rule_id = "LICENSE_COMPAT_001"
    rule_name = "多许可证兼容性检测"
    category = "license"
    priority = 48  # 略低于 LicenseCheckRule (50)

    def analyze(self, component: Component, context: dict[str, Any]) -> list[Finding]:
        """检测组件与项目中其他组件的许可证兼容性。

        Args:
            component: 当前分析的组件
            context: 分析上下文，应包含 "all_components" 键

        Returns:
            兼容性相关的 Finding 列表
        """
        findings: list[Finding] = []
        current_spdx = component.license_spdx_id or ""

        if not current_spdx:
            return findings

        # 从上下文获取所有组件
        all_components: list[Component] = context.get("all_components", [])
        if not all_components:
            return findings

        current_normalized = _normalize_spdx(current_spdx)

        # 检查当前组件与每个其他组件的许可证兼容性
        checked_pairs: set[tuple[str, str]] = set()

        for other in all_components:
            other_spdx = other.license_spdx_id or ""
            if not other_spdx or other.name == component.name:
                continue

            other_normalized = _normalize_spdx(other_spdx)

            # 避免重复检查同一对
            pair = (current_normalized, other_normalized)
            reverse_pair = (other_normalized, current_normalized)
            if pair in checked_pairs or reverse_pair in checked_pairs:
                continue
            checked_pairs.add(pair)

            # 检查兼容性
            result = self._check_compatibility(current_normalized, other_normalized)

            if result == "incompatible":
                severity = "high"
                desc = (
                    f"许可证不兼容：组件 {component.name} ({current_spdx}) "
                    f"与组件 {other.name} ({other_spdx}) 的许可证不兼容"
                )
                rec = (
                    f"建议替换 {component.name} 或 {other.name} 的许可证兼容版本。"
                    f"使用同一许可证族（如 MIT/MIT）或兼容的宽松许可证可解决冲突。"
                )
                findings.append(self._make_finding(
                    component, severity, desc, rec,
                    conflict_with=other.name,
                    conflict_license=other_spdx,
                    compat_type="incompatible",
                ))

            elif result == "conditional":
                severity = "medium"
                desc = (
                    f"许可证条件兼容：组件 {component.name} ({current_spdx}) "
                    f"与组件 {other.name} ({other_spdx}) 的许可证需满足特定条件才能兼容"
                )
                rec = (
                    f"检查 {current_spdx} 和 {other_spdx} 的具体条款。"
                    f"通常需要以 {current_spdx} 的条款分发组合代码。"
                )
                findings.append(self._make_finding(
                    component, severity, desc, rec,
                    conflict_with=other.name,
                    conflict_license=other_spdx,
                    compat_type="conditional",
                ))

            elif result == "one_way":
                severity = "info"
                desc = (
                    f"单向兼容：组件 {component.name} ({current_spdx}) "
                    f"可以兼容组件 {other.name} ({other_spdx}) 的许可证，但反向不成立"
                )
                rec = (
                    f"如果项目整体以 {other_spdx} 分发，需评估 {current_spdx} 组件的引入影响。"
                )
                findings.append(self._make_finding(
                    component, severity, desc, rec,
                    conflict_with=other.name,
                    conflict_license=other_spdx,
                    compat_type="one_way",
                ))

        # 去重：相同的 rule_id + component_name 只保留最严重的
        return self._deduplicate_by_severity(findings)

    def _check_compatibility(self, spdx_a: str, spdx_b: str) -> str:
        """检查两个 SPDX ID 的兼容性。

        Args:
            spdx_a: 第一个许可证 SPDX ID
            spdx_b: 第二个许可证 SPDX ID

        Returns:
            兼容性结果: compatible / incompatible / conditional / one_way
        """
        if spdx_a == spdx_b:
            return "compatible"

        # 从矩阵中查找
        row = _LICENSE_COMPAT_MATRIX.get(spdx_a, {})
        result = row.get(spdx_b)
        if result:
            return result

        # 尝试反向查找
        row = _LICENSE_COMPAT_MATRIX.get(spdx_b, {})
        result = row.get(spdx_a)
        if result:
            # 反向查找时交换 one_way 的方向
            if result == "one_way":
                return "compatible"  # B 兼容 A，所以方向正确
            return result

        # 都不在矩阵中，保守返回 incompatibility 提示
        return "incompatible"

    def _make_finding(
        self, component: Component, severity: str, description: str,
        recommendation: str, **extra: Any,
    ) -> Finding:
        """辅助创建 Finding 对象。"""
        return Finding(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            category=self.category,
            severity=severity,
            description=description,
            recommendation=recommendation,
            component_name=component.name,
            component_version=component.version,
            extra_data={
                "check_type": "license_compatibility",
                **extra,
            },
        )

    @staticmethod
    def _deduplicate_by_severity(findings: list[Finding]) -> list[Finding]:
        """按 severity 去重：同一组件+同类型只保留最严重的。

        Args:
            findings: 原始 Finding 列表

        Returns:
            去重后的 Finding 列表
        """
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        seen: dict[tuple[str, str], Finding] = {}
        for f in findings:
            # 使用冲突组件名作为去重 key
            conflict = f.extra_data.get("conflict_with", "")
            dedup_key = (f.component_name, conflict)
            if dedup_key not in seen:
                seen[dedup_key] = f
            else:
                existing = seen[dedup_key]
                if severity_order.get(f.severity, 99) < severity_order.get(existing.severity, 99):
                    seen[dedup_key] = f
        return list(seen.values())
