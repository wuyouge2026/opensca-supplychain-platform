"""等保 2.0 合规检查器。"""

import logging
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)


class ComplianceChecker:
    """等保 2.0 合规映射检查器。
    
    根据扫描发现的 Finding，自动匹配等保控制项，
    生成合规状态评估。
    """
    
    def __init__(self, mapping_path: str = ""):
        self.mapping_path = mapping_path or str(
            Path(__file__).parent / "dbd_mapping.yaml"
        )
        self._mapping = None
    
    def load_mapping(self) -> list[dict]:
        """加载等保映射配置。"""
        if self._mapping is not None:
            return self._mapping
        
        path = Path(self.mapping_path)
        if not path.exists():
            logger.warning(f"等保映射文件不存在: {path}")
            self._mapping = []
            return self._mapping
        
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        
        self._mapping = data.get("items", [])
        return self._mapping
    
    def check(self, all_findings: list) -> list[dict]:
        """根据 Findings 检查等保合规状态。
        
        Args:
            all_findings: 所有 Finding 对象列表
            
        Returns:
            每个等保控制项的合规评估结果
        """
        mapping = self.load_mapping()
        if not mapping:
            return []
        
        # 按 rule_id 前缀分组 Finding（用于快速查找）
        finding_rules = set()
        for f in all_findings:
            # 先按 "-" 分割获取前缀部分（去掉版本号如 -001）
            rid = f.rule_id
            if "-" in rid:
                prefix = rid.split("-")[0]
            else:
                prefix = rid
            finding_rules.add(prefix)
            # 如果是下划线分隔的复合前缀（如 CN_VULN），也添加各部分
            if "_" in prefix:
                for part in prefix.split("_"):
                    if part:
                        finding_rules.add(part)
            # 也检查 extra_data.source
            source = f.extra_data.get("source", "")
            if source:
                finding_rules.add(source.upper().replace("-", "_"))
        
        results = []
        for item in mapping:
            # 检查关联的规则是否在发现中
            matched_rules = []
            for rule in item.get("related_rules", []):
                if rule in finding_rules:
                    matched_rules.append(rule)
            
            # 确定合规状态
            critical_findings = [
                f for f in all_findings 
                if f.severity in ("critical", "high") 
                and any(f.rule_id.startswith(r) for r in item.get("related_rules", []))
            ]
            
            if critical_findings:
                status = "不符合"
            elif matched_rules:
                # 有相关规则被检查，但无严重问题
                high_sev = [f for f in all_findings if any(f.rule_id.startswith(r) for r in item.get("related_rules", []))]
                if high_sev:
                    status = "部分符合"
                else:
                    status = "符合"
            else:
                status = "未覆盖"
            
            severity_map = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
            
            results.append({
                "id": item["id"],
                "name": item["name"],
                "description": item["description"],
                "evaluation_items": item.get("evaluation_items", []),
                "matched_rules": matched_rules,
                "status": status,
                "severity": severity_map.get(item.get("severity", "medium"), "中危"),
            })
        
        return results
