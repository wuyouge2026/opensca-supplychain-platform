"""风险评分计算器（按文档规范重写）。

评分方向：0-100，越高越危险。
公式：
  组件分 = MIN(100, 最高发现分 + Σ(其他发现分) × 0.35)
  项目分 = MIN(100, 最大组件分 × 0.65 + Σ(所有组件分) / (组件数 × 3.2))
等级: none(0-14) < low(15-39) < medium(40-64) < high(65-84) < critical(85-100)
"""

import logging
from pathlib import Path
from typing import Any

import yaml

from opensca_scanner.core.models import EnhancedComponent, Finding
from opensca_scanner.core.scoring.threat_intel import ThreatIntel

logger = logging.getLogger(__name__)

# 风险发现基础分值
RISK_BASE_SCORES: dict[str, float] = {
    "malicious.confirmed": 95,
    "malicious.suspected": 80,
    "vulnerability.cvss_9_10": 85,
    "vulnerability.cvss_7_9": 70,
    "vulnerability.cvss_4_7": 50,
    "vulnerability.cvss_0_4": 25,
    "source.git": 48,
    "source.url": 48,
    "source.local": 38,
    "version.unpinned": 42,
    "version.prerelease": 18,
    "registry.unapproved": 68,
    "license.strong_copyleft": 70,
    "license.incompatible": 80,
    "license.unknown": 40,
    "component.deprecated": 35,
}

# 严重程度到基础分的回退映射（用于未匹配 rule_id 的旧规则）
SEVERITY_BASE_SCORES: dict[str, float] = {
    "critical": 85,
    "high": 65,
    "medium": 40,
    "low": 15,
    "info": 5,
}

# 等级阈值元组 (lower, upper, label, label_cn)
SEVERITY_LEVELS: list[tuple[float, float, str, str]] = [
    (0, 15, "None", "无风险"),
    (15, 40, "Low", "低风险"),
    (40, 65, "Medium", "中风险"),
    (65, 85, "High", "高风险"),
    (85, 100.001, "Critical", "极危"),
]

# 综合分/组件分系数默认值（可由 weights.yaml 覆盖，见 project_score/component_score）
DEFAULT_PROJECT_SCORE_WEIGHTS: dict[str, float] = {
    "max_component_weight": 0.65,
    "mean_share_divisor": 3.2,
}
DEFAULT_COMPONENT_SCORE_WEIGHTS: dict[str, float] = {
    "other_findings_weight": 0.35,
}

# 维度权重默认值（仅用于报告解释各维度相对重要性，不参与求和）
DEFAULT_DIMENSION_WEIGHTS: dict[str, float] = {
    "vulnerability": 0.30,
    "malicious": 0.25,
    "license": 0.15,
    "source_risk": 0.10,
    "version_policy": 0.10,
    "deprecated": 0.05,
    "exploit": 0.05,
}

# rule_id 到 category 和中文名的映射
RULE_CATEGORY: dict[str, tuple[str, str]] = {
    "malicious.confirmed": ("malicious", "恶意依赖"),
    "malicious.suspected": ("malicious", "恶意依赖"),
    "vulnerability.cvss_9_10": ("vulnerability", "漏洞风险"),
    "vulnerability.cvss_7_9": ("vulnerability", "漏洞风险"),
    "vulnerability.cvss_4_7": ("vulnerability", "漏洞风险"),
    "vulnerability.cvss_0_4": ("vulnerability", "漏洞风险"),
    "source.git": ("source_risk", "来源风险"),
    "source.url": ("source_risk", "来源风险"),
    "source.local": ("source_risk", "来源风险"),
    "version.unpinned": ("version_policy", "版本风险"),
    "version.prerelease": ("version_policy", "版本风险"),
    "registry.unapproved": ("source_risk", "仓库风险"),
    "license.strong_copyleft": ("license", "许可证风险"),
    "license.incompatible": ("license", "许可证风险"),
    "license.unknown": ("license", "许可证风险"),
    "component.deprecated": ("deprecated", "废弃组件"),
}

# 旧规则前缀到类别的映射
LEGACY_RULE_PREFIX: dict[str, str] = {
    "MALICIOUS": "malicious",
    "SOURCE_RISK": "source_risk",
    "VERSION_POLICY": "version_policy",
    "LICENSE_CHECK": "license",
    "CN_VULN": "vulnerability",
    "VULN": "vulnerability",
}


def get_base_score(rule_id: str) -> float:
    """根据 rule_id 获取基础分，找不到返回 0"""
    return RISK_BASE_SCORES.get(rule_id, 0.0)


def get_severity_label(score: float) -> str:
    """根据分数获取风险等级英文标签"""
    for low, high, label, _ in SEVERITY_LEVELS:
        if low <= score < high:
            return label
    return "None"


def get_severity_label_cn(score: float) -> str:
    """根据分数获取风险等级中文标签"""
    for low, high, _, label_cn in SEVERITY_LEVELS:
        if low <= score < high:
            return label_cn
    return "无风险"


class ScoreCalculator:
    """风险评分计算器（按文档规范）。

    评分方向：0-100，越高越危险。
    """

    REACHABILITY_FACTORS: dict[str, float] = {
        "reachable": 1.0,
        "unreachable": 0.3,
        "unknown": 0.7,
        "no_info": 1.0,
    }

    def __init__(self, weights_path: str = "", threat_intel: "ThreatIntel | None" = None):
        """初始化计算器。

        Args:
            weights_path: weights.yaml 路径（可选）
            threat_intel: KEV/EPSS 优先级数据（G-04；缺省时自动从 OPENSCA_LIBPACK_ROOT
                加载，库缺失则退化为无标注、不加分）
        """
        self.risk_base_scores = dict(RISK_BASE_SCORES)
        self.project_weights = dict(DEFAULT_PROJECT_SCORE_WEIGHTS)
        self.component_weights = dict(DEFAULT_COMPONENT_SCORE_WEIGHTS)
        self.dimension_weights = dict(DEFAULT_DIMENSION_WEIGHTS)
        if weights_path:
            self._load_config(weights_path)
        self.threat_intel = threat_intel if threat_intel is not None else ThreatIntel()

    def _load_config(self, weights_path: str) -> None:
        """从 YAML 加载配置（基础分、综合分系数、维度权重）"""
        wpath = Path(weights_path)
        if not wpath.exists():
            return
        try:
            with open(wpath, encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if not data:
                return
            if "risk_base_scores" in data:
                self.risk_base_scores.update(data["risk_base_scores"])
            if isinstance(data.get("project_score"), dict):
                self.project_weights.update(
                    {k: float(v) for k, v in data["project_score"].items()}
                )
            if isinstance(data.get("component_score"), dict):
                self.component_weights.update(
                    {k: float(v) for k, v in data["component_score"].items()}
                )
            if isinstance(data.get("dimension_weights"), dict):
                self.dimension_weights.update(
                    {k: float(v) for k, v in data["dimension_weights"].items()}
                )
        except (yaml.YAMLError, OSError, TypeError, ValueError) as e:
            logger.warning(f"加载权重配置失败: {e}")

    def _get_finding_score(self, finding: Finding) -> float:
        """获取单个 Finding 的基础分。

        优先级：risk_base_scores > extra_data.base_score > severity 映射
        对 vulnerability 类 finding 额外应用可达性折扣因子。

        Args:
            finding: 单个发现

        Returns:
            基础分 (0.0-100.0)
        """
        base = self.risk_base_scores.get(finding.rule_id, 0.0)
        base = finding.extra_data.get("base_score", base)
        if base == 0.0:
            base = SEVERITY_BASE_SCORES.get(finding.severity, 0.0)

        # 应用可达性折扣因子（仅对 vulnerability 类 finding）
        source = finding.extra_data.get("source", "")
        is_vulnerability = (
            finding.category == "vulnerability"
            or source in ("depreach", "osv-scanner", "trivy")
        )

        if is_vulnerability:
            reachability_factor = self._get_reachability_factor(finding)
            base = base * reachability_factor
            # G-04：KEV/EPSS 修复优先级——在可达性折扣之后应用，
            # 保证「在野利用」的漏洞不会被不可达折扣压到排序后面
            cve = ThreatIntel.extract_cve(finding.extra_data or {}, finding.rule_id)
            if cve:
                boosted, tags = self.threat_intel.apply_priority(base, cve)
                base = boosted
                if tags:
                    finding.extra_data = {**(finding.extra_data or {}), **tags}

        return base

    def _get_reachability_factor(self, finding: Finding) -> float:
        """根据可达性信息返回折扣因子。

        规则：
        - DepReach: reachability -> any is_reachable=True → 1.0, 否则 → 0.3
        - OSV-Scanner: is_called=True → 1.0, False → 0.3, None → 0.7
        - Trivy/Semgrep/Jelly: 无可达性信息 → 0.7（默认保守降权）
        - Pipeline 规则（非引擎来源）: 1.0（不降权）

        Returns:
            折扣因子 (0.0-1.0)
        """
        extra = finding.extra_data or {}
        source = extra.get("source", "")

        if source == "depreach":
            # DepReach: 检查 reachability 中是否有 is_reachable=True
            reachability = extra.get("reachability", {})
            if not reachability or not isinstance(reachability, dict):
                return self.REACHABILITY_FACTORS["unknown"]
            for info in reachability.values():
                if isinstance(info, dict) and info.get("is_reachable"):
                    return self.REACHABILITY_FACTORS["reachable"]
            return self.REACHABILITY_FACTORS["unreachable"]

        if source == "osv-scanner":
            # OSV-Scanner: is_called=True/False/None
            is_called = extra.get("is_called")
            if is_called is True:
                return self.REACHABILITY_FACTORS["reachable"]
            if is_called is False:
                return self.REACHABILITY_FACTORS["unreachable"]
            return self.REACHABILITY_FACTORS["unknown"]

        if source in ("trivy", "semgrep", "jelly"):
            # 这些引擎暂无可达性信息，保守降权
            return self.REACHABILITY_FACTORS["unknown"]

        # Pipeline 规则或未知来源，不降权
        return self.REACHABILITY_FACTORS["no_info"]

    def calculate_component_score(self, findings: list[Finding]) -> float:
        """计算单个组件的风险分。

        公式: MIN(100, 最高发现分 + Σ(其他发现分) × other_findings_weight)
        其中 other_findings_weight 取自 weights.yaml 的 component_score 段。

        Args:
            findings: 属于该组件的所有 Finding

        Returns:
            组件风险分 (0-100)
        """
        if not findings:
            return 0.0

        # 按基础分降序（VEX 已声明 false_positive / closed 的发现不计分）
        active = [f for f in findings if self._is_scored(f)]
        if not active:
            return 0.0
        scores = []
        for f in active:
            scores.append(self._get_finding_score(f))

        scores.sort(reverse=True)
        highest = scores[0]
        others_sum = sum(scores[1:])
        marginal = self.component_weights.get("other_findings_weight", 0.35)

        score = highest + others_sum * marginal
        return round(min(100.0, score), 2)

    def calculate_project_score(
        self, components: list[EnhancedComponent]
    ) -> tuple[float, str]:
        """计算项目综合风险分。

        公式: MIN(100, 最大组件分 × max_component_weight
                     + Σ(所有组件分) / (组件数 × mean_share_divisor))

        "加权"落在两个系数上（最差组件主导 + 整体摊薄），系数来自 weights.yaml；
        综合分**不是**维度分的加权和——维度分之间不可加，见
        :meth:`calculate_dimension_scores`。

        Args:
            components: 所有增强组件

        Returns:
            (project_score, severity_label)
        """
        if not components:
            return 0.0, "None"

        scores = [c.risk_score for c in components]
        max_score = max(scores)
        sum_scores = sum(scores)
        n = len(components)

        max_weight = self.project_weights.get("max_component_weight", 0.65)
        divisor = self.project_weights.get("mean_share_divisor", 3.2)
        if divisor <= 0:
            # 配置写错时不让分数炸掉：退回默认分母并告警
            logger.warning("mean_share_divisor 必须为正，回退 3.2（当前=%s）", divisor)
            divisor = 3.2

        term1 = max_score * max_weight
        term2 = sum_scores / (n * divisor)
        project_score = round(min(100.0, term1 + term2), 2)
        severity = get_severity_label(project_score)

        return project_score, severity

    def calculate_dimension_scores(
        self, all_findings: list[Finding]
    ) -> dict[str, float]:
        """计算各维度分（用于雷达图）。

        维度：恶意依赖 / 漏洞风险 / 来源风险 / 版本策略 / 许可证 / 废弃组件 / 利用优先级。

        口径（问题清单第 6 项修正）：
        - 前六个维度 = 该维度下所有发现基础分的**算术平均**（0-100）；
        - ``exploit`` 维度此前恒为 0（模型里叫 ``exploit_difficulty``），现按在野
          利用信号计算（KEV > EPSS > 严重程度回退），不再是一个永远为 0 的假维度；
        - **维度分之间不可相加**：它们是并列的观测维度，综合分由
          :meth:`calculate_project_score` 按组件口径给出。weights.yaml 的
          ``dimension_weights`` 只用于报告里解释相对重要性。

        Args:
            all_findings: 所有 Finding

        Returns:
            维度名 -> 分数（0-100，越高越危险）
        """
        dimensions = {
            "malicious": 0.0,
            "vulnerability": 0.0,
            "source_risk": 0.0,
            "version_policy": 0.0,
            "license": 0.0,
            "deprecated": 0.0,
            "exploit": 0.0,
        }

        # VEX 豁免（false_positive / closed）不计入维度评分与利用优先级
        all_findings = [f for f in all_findings if self._is_scored(f)]
        # 按 category 分组 Finding
        cat_findings: dict[str, list[Finding]] = {k: [] for k in dimensions if k != "exploit"}
        for f in all_findings:
            cat = self._get_finding_category(f)
            if cat in cat_findings:
                cat_findings[cat].append(f)

        for cat, findings in cat_findings.items():
            if not findings:
                dimensions[cat] = 0.0
            else:
                total = 0.0
                for f in findings:
                    total += self._get_finding_score(f)
                dimensions[cat] = round(total / len(findings), 2)

        # 利用优先级维度：只看漏洞类发现（其余类型没有"利用"语义）
        exploit_scores = [
            self._get_exploit_priority_score(f)
            for f in all_findings
            if self._get_finding_category(f) == "vulnerability"
        ]
        if exploit_scores:
            dimensions["exploit"] = round(sum(exploit_scores) / len(exploit_scores), 2)

        return dimensions

    @staticmethod
    def _is_scored(finding: Finding) -> bool:
        """VEX 已声明为 false_positive / closed 的发现不参与评分。"""
        status = str(getattr(finding, "status", "") or "").strip().lower()
        return status not in {"false_positive", "closed"}

    def _get_exploit_priority_score(self, finding: Finding) -> float:
        """单个漏洞发现的"利用优先级"分（0-100，越高越危险）。

        为什么需要：``exploit_difficulty`` 此前在模型里存在但恒填 0，雷达图上这条
        维度是假的。既然 KEV/EPSS 已经随评分写进 extra_data（见
        :meth:`_get_finding_score`），就应该把它反映出来，而不是留一个常数。

        优先级：在野利用（KEV）> EPSS 概率 > 严重程度回退。

        Args:
            finding: 漏洞类发现

        Returns:
            利用优先级分 (0.0-100.0)
        """
        extra = finding.extra_data or {}

        if extra.get("known_exploited"):
            return 95.0

        epss = extra.get("epss_score")
        if isinstance(epss, (int, float)):
            if epss >= 0.5:
                return 85.0
            if epss >= 0.1:
                return 65.0
            if epss > 0:
                return 50.0
            # EPSS 明确为 0：确实低，但不是"没数据"
            return 30.0

        # 无外部情报时按严重程度回退（不入库假数据，只是估算）
        return {
            "critical": 80.0,
            "high": 65.0,
            "medium": 45.0,
            "low": 25.0,
            "info": 10.0,
        }.get(str(finding.severity or "").lower(), 40.0)

    def _get_finding_category(self, f: Finding) -> str:
        """获取 Finding 对应的维度类别。"""
        # 先检查精确映射
        if f.rule_id in RULE_CATEGORY:
            return RULE_CATEGORY[f.rule_id][0]
        # 再检查前缀映射（旧规则）
        prefix = f.rule_id.split("_")[0] if "_" in f.rule_id else ""
        if prefix in LEGACY_RULE_PREFIX:
            return LEGACY_RULE_PREFIX[prefix]
        # 最后使用 f.category
        cat = getattr(f, "category", "")
        if cat in ["malicious", "vulnerability", "source_risk", "version_policy", "license", "deprecated"]:
            return cat
        return "vulnerability"

    def _aggregate_findings(
        self, all_findings: list[Finding]
    ) -> dict[str, list[dict[str, Any]]]:
        """按维度聚合 Finding 用于报告。

        Returns:
            {维度名: [{rule_id, base_score, count, findings}, ...], ...}
        """
        grouped: dict[str, list[dict[str, Any]]] = {}
        for f in all_findings:
            cat = self._get_finding_category(f)
            RULE_CATEGORY.get(f.rule_id, ("", f.rule_id))[1] if f.rule_id in RULE_CATEGORY else f.rule_id
            if cat not in grouped:
                grouped[cat] = []
            base = self.risk_base_scores.get(f.rule_id, 0.0)
            base = f.extra_data.get("base_score", base)
            if base == 0.0:
                base = SEVERITY_BASE_SCORES.get(f.severity, 0.0)
            grouped[cat].append({
                "rule_id": f.rule_id,
                "base_score": base,
                "description": f.description,
                "recommendation": f.recommendation,
                "component_name": f.component_name,
                "component_version": f.component_version,
                "severity": f.severity,
                "extra_data": f.extra_data,
            })
        return grouped
