"""等保 2.0 合规检查器。

支持多种行业基线（等保 2.0、金融行业、基础评估），
根据扫描发现的 Finding 自动匹配合规控制项。
"""

import json
import logging
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

# 内置基线映射
BASELINE_REGISTRY: dict[str, str] = {
    "dbll": "compliance_baselines.json",
    "financial": "compliance_baselines.json",
    "basic": "compliance_baselines.json",
}


class ComplianceChecker:
    """合规检查器。

    支持等保 2.0 / 金融行业 / 基础评估等多种行业基线。
    """

    def __init__(self, mapping_path: str = "", baseline_id: str = "dbll"):
        self.mapping_path = mapping_path or str(
            Path(__file__).parent / "dbd_mapping.yaml"
        )
        self.baseline_id = baseline_id
        self._mapping = None
        self._baselines: dict = {}

    def load_mapping(self) -> list[dict]:
        """加载等保映射配置（兼容旧接口）。"""
        if self._mapping is not None:
            return self._mapping

        path = Path(self.mapping_path)
        if not path.exists():
            logger.warning(f"等保映射文件不存在: {path}")
            self._mapping = []
            return self._mapping

        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)

        self._mapping = data.get("items", [])
        return self._mapping

    def list_baselines(self) -> list[dict[str, str]]:
        """列出所有可用的行业基线。

        Returns:
            [{"id": "dbll", "name": "等保 2.0", "description": "..."}, ...]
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
            baseline_id: 基线 ID（dbll/financial/basic），为空则使用构造函数指定的

        Returns:
            每个合规控制项的评估结果
        """
        baseline_id = baseline_id or self.baseline_id

        # 尝试从 baselines JSON 加载
        controls = self._load_baseline_controls(baseline_id)
        if not controls:
            # 回退到旧 YAML 映射
            logger.info(f"基线 '{baseline_id}' 未找到，回退到旧映射")
            mapping = self.load_mapping()
            if not mapping:
                return []
            controls = []
            for item in mapping:
                severity_map = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
                controls.append({
                    "id": item["id"],
                    "name": item["name"],
                    "description": item.get("description", ""),
                    "evaluation_items": item.get("evaluation_items", []),
                    "related_rules": item.get("related_rules", []),
                    "severity": severity_map.get(item.get("severity", "medium"), "中危"),
                })

        # 按 rule_id 前缀分组 Finding
        finding_rules = set()
        for f in all_findings:
            rid = f.rule_id
            prefix = rid.split("-")[0] if "-" in rid else rid
            finding_rules.add(prefix)
            if "_" in prefix:
                for part in prefix.split("_"):
                    if part:
                        finding_rules.add(part)
            source = f.extra_data.get("source", "")
            if source:
                finding_rules.add(source.upper().replace("-", "_"))

        results = []
        for item in controls:
            related = item.get("related_rules", [])
            matched = [r for r in related if r in finding_rules]

            # 确定合规状态
            critical_findings = [
                f for f in all_findings
                if f.severity in ("critical", "high")
                and any(f.rule_id.startswith(r) for r in related)
            ]

            if critical_findings:
                status = "不符合"
            elif matched:
                high_sev = [f for f in all_findings if any(f.rule_id.startswith(r) for r in related)]
                status = "部分符合" if high_sev else "符合"
            else:
                status = "未覆盖"

            results.append({
                "id": item["id"],
                "name": item["name"],
                "description": item.get("description", ""),
                "evaluation_items": item.get("evaluation_items", []),
                "matched_rules": matched,
                "status": status,
                "severity": item.get("severity", "中危"),
            })

        return results

    def _load_baselines(self) -> list[dict]:
        """加载所有行业基线。"""
        if self._baselines:
            return self._baselines.get("baselines", [])

        path = Path(__file__).parent / "compliance_baselines.json"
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
