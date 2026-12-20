"""等保 2.0 合规检查器。

支持多种行业基线（等保 2.0 通用要求、供应链安全专项、金融行业、基础评估），
根据扫描发现的 Finding 自动匹配合规控制项。

注意：本模块**只有一份数据源** —— ``compliance_baselines.json``。历史上等保通用
要求放在 ``dbd_mapping.yaml``，而供应链专项在 JSON 里也使用 8.1.1–8.1.6 这组
GB/T 22239-2019 条款号，导致同一个 id 有两种含义、同一扫描在不同查询形式下结论
不同。现已拆成两个基线，切勿再合并：

- ``dengbao_general``：「等保 2.0 通用要求」，id 8.1.1–8.1.6 是真实 GB/T 22239-2019
  8.1 条款号；不传 baseline 参数时的默认基线就是它。
- ``dbll_v2``：「供应链安全专项」，产品自定义控制项，id 为 SC.1–SC.6（不是 GB 条款号；
  2026-12-15 从 8.1.x 改为 SC.x）。``dbd_mapping.yaml`` 已删除，``load_mapping()`` 从
  ``dengbao_general`` 基线读取以兼容旧接口。
"""

import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

# 不传 baseline 时的默认基线：等保 2.0 通用要求（沿用旧 YAML 的内容）。
DEFAULT_BASELINE_ID = "dengbao_general"

# 旧接口 load_mapping() 读取的基线。
MAPPING_BASELINE_ID = "dengbao_general"

# 基线 JSON 用英文严重度；check() 对外统一输出中文标签（沿用旧 YAML 路径的输出）。
SEVERITY_LABELS = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
}
_SEVERITY_VALUES = set(SEVERITY_LABELS.values())


def _severity_label(value: str) -> str:
    """把英文严重度或已转换的中文标签统一成中文标签。"""
    if value in SEVERITY_LABELS:
        return SEVERITY_LABELS[value]
    if value in _SEVERITY_VALUES:
        return value
    return "中危"

# 内置基线映射（均来自同一份 compliance_baselines.json）
BASELINE_REGISTRY: dict[str, str] = {
    "dengbao_general": "compliance_baselines.json",
    "dbll_v2": "compliance_baselines.json",
    "financial_2024": "compliance_baselines.json",
    "basic": "compliance_baselines.json",
}


class ComplianceChecker:
    """合规检查器。

    支持等保 2.0 通用要求 / 供应链安全专项 / 金融行业 / 基础评估等多种基线。
    """

    def __init__(self, mapping_path: str = "", baseline_id: str = DEFAULT_BASELINE_ID):
        self.mapping_path = mapping_path or str(
            Path(__file__).parent / "compliance_baselines.json"
        )
        self.baseline_id = baseline_id
        self._mapping = None
        self._baselines: dict = {}

    def load_mapping(self) -> list[dict]:
        """加载等保通用要求控制项（兼容旧接口）。

        单一数据源：优先从 ``compliance_baselines.json`` 的 ``dengbao_general``
        基线读取；``mapping_path`` 指向不存在的文件时返回空列表。
        """
        if self._mapping is not None:
            return self._mapping

        self._mapping = self._load_baseline_controls(MAPPING_BASELINE_ID)
        if not self._mapping:
            logger.warning(f"等保映射基线不存在或为空: {MAPPING_BASELINE_ID}")
        return self._mapping

    def list_baselines(self) -> list[dict[str, str]]:
        """列出所有可用的行业基线。

        Returns:
            [{"id": "dengbao_general", "name": "等保 2.0 通用要求", "description": "..."}, ...]
        """
        baselines = self._load_baselines()
        return [
            {"id": b["id"], "name": b["name"], "description": b["description"]}
            for b in baselines
        ]

    def check(self, all_findings: list, baseline_id: str = "") -> list[dict]:
        """根据 Findings 检查合规状态。

        Args:
            all_findings: 所有 Finding 对象列表
            baseline_id: 基线 ID（dengbao_general/dbll_v2/financial_2024/basic），
                为空则使用构造函数指定的（默认 dengbao_general）

        Returns:
            每个合规控制项的评估结果
        """
        baseline_id = baseline_id or self.baseline_id

        # 从 baselines JSON 加载
        controls = self._load_baseline_controls(baseline_id)
        if not controls:
            # 未知基线回退到等保通用要求（HTTP 层已做 400 校验，这里只兜底内部调用）
            logger.info(f"基线 '{baseline_id}' 未找到，回退到 {DEFAULT_BASELINE_ID}")
            mapping = self.load_mapping()
            if not mapping:
                return []
            severity_map = SEVERITY_LABELS
            controls = [
                {
                    "id": item["id"],
                    "name": item["name"],
                    "description": item.get("description", ""),
                    "evaluation_items": item.get("evaluation_items", []),
                    "related_rules": item.get("related_rules", []),
                    "severity": severity_map.get(item.get("severity", "medium"), "中危"),
                }
                for item in mapping
            ]

        def _finding_tags(f) -> set[str]:
            """发现的检测器/规则标签集合（rule_id 前缀 + source 归一）。

            Trivy 的 rule_id 是 CVE-*（前缀 CVE），OSV-Scanner 的 source 是 osv-scanner；
            基线里写的是 TRIVY / OSVSCANNER，单靠 rule_id 前缀判定会把高危 Trivy 发现
            误判为“符合”。
            """
            rid = f.rule_id or ""
            tags: set[str] = set()
            prefix = rid.split("-")[0] if "-" in rid else rid
            tags.add(prefix)
            if "_" in prefix:
                tags.update(part for part in prefix.split("_") if part)
            source = (f.extra_data or {}).get("source", "")
            if source:
                up = str(source).upper()
                tags.add(up.replace("-", "_"))
                tags.add(up.replace("-", ""))
            return tags

        # 按 rule_id 前缀 + source 分组 Finding
        finding_rules: set[str] = set()
        for f in all_findings:
            finding_rules |= _finding_tags(f)

        results = []
        for item in controls:
            related = item.get("related_rules", [])
            matched = [r for r in related if r in finding_rules]
            related_set = set(related)
            related_findings = [f for f in all_findings if _finding_tags(f) & related_set]

            # 确定合规状态（同一口径：命中即相关，不再一处按 source、一处只按 rule_id 前缀）
            critical_findings = [
                f for f in related_findings if f.severity in ("critical", "high")
            ]

            if critical_findings:
                status = "不符合"
            elif matched:
                status = "部分符合" if related_findings else "符合"
            else:
                status = "未覆盖"

            results.append({
                "id": item["id"],
                "name": item["name"],
                "description": item.get("description", ""),
                "evaluation_items": item.get("evaluation_items", []),
                "matched_rules": matched,
                "status": status,
                "severity": _severity_label(item.get("severity", "medium")),
            })

        return results

    def _load_baselines(self) -> list[dict]:
        """加载所有行业基线。"""
        if self._baselines:
            return self._baselines.get("baselines", [])

        path = Path(self.mapping_path)
        if not path.exists():
            logger.warning(f"基线文件不存在: {path}")
            return []

        try:
            with open(path, encoding="utf-8") as f:
                self._baselines = json.load(f)
            return self._baselines.get("baselines", [])
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"加载基线文件失败: {e}")
            return []

    def _load_baseline_controls(self, baseline_id: str) -> list[dict]:
        """加载指定基线的控制项列表。"""
        baselines = self._load_baselines()
        for b in baselines:
            if b["id"] == baseline_id:
                return b.get("controls", [])
        return []
