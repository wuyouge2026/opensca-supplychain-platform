"""恶意包检测规则。

根据恶意包黑名单（malicious_packages.json）检测组件是否存在
typosquatting（域名仿冒）或 dependency-confusion（依赖混淆）风险。
使用精确匹配和 Levenshtein 距离模糊匹配算法。
"""

import logging
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)


class MaliciousRule(BaseRule):
    """恶意包检测规则。

    加载恶意包黑名单 JSON 数据，通过组件名精确匹配和
    Levenshtein 距离模糊匹配（阈值 <= 2）检测恶意包。
    """

    rule_id = "MALICIOUS_001"
    rule_name = "恶意包检测"
    category = "malicious"
    priority = 20

    def __init__(self, blacklist_path: str = ""):
        """初始化 MaliciousRule。

        Args:
            blacklist_path: 恶意包黑名单 JSON 文件路径
        """
        self.blacklist_path = blacklist_path
        self._blacklist: list[dict[str, Any]] | None = None

    def analyze(
        self, component: Component, context: dict[str, Any]
    ) -> list[Finding]:
        """检测组件是否匹配恶意包黑名单。

        先做组件名精确匹配，再做 Levenshtein 距离模糊匹配（阈值 <= 2）。

        Args:
            component: 待分析的组件
            context: 分析上下文

        Returns:
            匹配到的 Finding 列表
        """
        findings: list[Finding] = []
        blacklist = self._load_blacklist()

        if not blacklist:
            logger.warning("恶意包黑名单为空或加载失败，跳过检测")
            return findings

        comp_name = component.name

        for entry in blacklist:
            blacklist_name = entry["name"]

            # 精确匹配（大小写不敏感）
            if comp_name.lower() == blacklist_name.lower():
                finding = self._build_finding(
                    component, entry, blacklist_name, "exact"
                )
                findings.append(finding)
                continue

            # 模糊匹配（Levenshtein 距离 <= 2，大小写不敏感）。
            # 两道闸，都是为了不让"正品"背锅：
            #   1) 组件名等于条目的 target（被仿冒的正品）→ 跳过。黑名单收的是冒充者，
            #      拿正品名去和冒充者做模糊匹配必然命中（任务 90 实测：
            #      regenerator-runtime 与仿冒包 regeneraor-runteime 距离恰好 2）。
            #   2) 只对声明了 target 的策划型条目生效。OSV 来源的 MAL-* 条目 target
            #      为空，且条目数以万计，互相模糊碰撞只会制造噪声，故只做精确匹配。
            target = str(entry.get("target") or "").strip()
            if not target:
                continue
            if comp_name.lower() == target.lower():
                continue
            if self._fuzzy_match(comp_name, blacklist_name):
                finding = self._build_finding(
                    component, entry, blacklist_name, "fuzzy"
                )
                findings.append(finding)

        return findings

    def _load_blacklist(self) -> list[dict[str, Any]]:
        """加载恶意包黑名单 JSON 文件。

        Returns:
            黑名单条目列表
        """
        return self._load_json_db(
            "_blacklist", self.blacklist_path, self, "恶意包黑名单"
        )

    def _build_finding(
        self,
        component: Component,
        entry: dict[str, Any],
        blacklist_name: str,
        match_type: str,
    ) -> Finding:
        """构建恶意包检测 Finding。

        Args:
            component: 被检测的组件
            entry: 匹配到的黑名单条目
            blacklist_name: 黑名单中的包名
            match_type: 匹配类型（exact/fuzzy）

        Returns:
            构建的 Finding 对象
        """
        return Finding(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            category=self.category,
            severity=entry.get("severity", "high"),
            description=(
                f"组件 {component.name} 匹配恶意包黑名单: "
                f"{entry['name']}（{entry.get('description', '')}）"
            ),
            recommendation=(
                f"请确认是否意外引入了恶意包 {entry['name']}，"
                f"如确认误报请联系安全团队"
            ),
            extra_data={
                "blacklist_name": blacklist_name,
                "match_type": match_type,
                "match_target": entry.get("target", ""),
                "source": entry.get("source", ""),
                "reference": entry.get("reference", ""),
            },
            component_name=component.name,
            component_version=component.version,
        )

    def _fuzzy_match(self, name_a: str, name_b: str) -> bool:
        """使用 Levenshtein 距离进行模糊匹配。

        使用相对阈值避免短名称误报：
        - 短名称（<=4 字符）要求完全匹配
        - 中等名称（5-6 字符）允许 1 个编辑距离
        - 长名称（>6 字符）允许 2 个编辑距离

        Args:
            name_a: 待匹配的名称
            name_b: 黑名单中的名称

        Returns:
            如果 Levenshtein 距离在阈值内返回 True
        """
        a = name_a.lower()
        b = name_b.lower()
        min_len = min(len(a), len(b))
        # 动态阈值：短名严格，长名宽松
        if min_len <= 4:
            threshold = 0
        elif min_len <= 6:
            threshold = 1
        else:
            threshold = 2
        distance = self._levenshtein_distance(a, b)
        return distance <= threshold

    @staticmethod
    def _levenshtein_distance(a: str, b: str) -> int:
        """计算两个字符转之间的 Levenshtein 编辑距离。

        支持插入、删除、替换操作，每种操作代价为 1。

        Args:
            a: 第一个字符串
            b: 第二个字符串

        Returns:
            编辑距离值
        """
        if len(a) < len(b):
            a, b = b, a

        if not b:
            return len(a)

        prev_row = list(range(len(b) + 1))
        for i, ca in enumerate(a):
            curr_row = [i + 1]
            for j, cb in enumerate(b):
                cost = 0 if ca == cb else 1
                curr_row.append(
                    min(
                        curr_row[j] + 1,       # 插入
                        prev_row[j + 1] + 1,   # 删除
                        prev_row[j] + cost,    # 替换
                    )
                )
            prev_row = curr_row

        return prev_row[-1]
