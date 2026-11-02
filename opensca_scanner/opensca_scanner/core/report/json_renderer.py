"""JSON 报告渲染器。

将 Report 模型序列化为标准 JSON 格式输出。
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from opensca_scanner.core.models import (
    EnhancedComponent,
    Finding,
    Report,
    Vulnerability,
)
from opensca_scanner.core.report.renderer import ReportRenderer

logger = logging.getLogger(__name__)


class JSONRenderer(ReportRenderer):
    """JSON 报告渲染器。

    将 Report 模型序列化为标准 JSON 格式输出到文件。
    """

    def render(self, report: Report, output_path: str) -> str:
        """渲染报告为 JSON 文件。

        Args:
            report: 报告数据模型
            output_path: 输出 JSON 文件路径

        Returns:
            生成的 JSON 文件路径
        """
        data = self.render_to_dict(report)
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        logger.info(f"JSON 报告已生成: {output_path}")
        return str(output_path)

    def render_to_dict(self, report: Report) -> dict[str, Any]:
        """将 Report 转换为 JSON 兼容字典。

        Args:
            report: 报告数据模型

        Returns:
            可序列化的字典
        """
        return {
            # A-05：报告载荷顶层 schema 版本（发现级见 _findings_to_list）
            "schemaVersion": "1.0",
            "project_name": report.project_name,
            "scan_time": (
                report.scan_time.isoformat()
                if isinstance(report.scan_time, datetime)
                else str(report.scan_time)
            ),
            "engine": {
                "name": report.tool_name or "OpenSCA Security Analyzer",
                "version": report.engine_version,
            },
            "summary": {
                "total_components": report.total_components,
                "vulnerable_components": report.vulnerable_components,
                "total_findings": len(report.all_findings),
                "overall_score": report.overall_score,
                "overall_level": report.overall_level,
                "dimension_scores": self._dimension_scores_to_dict(
                    report.dimension_scores
                ),
            },
            "dimension_scores": self._dimension_scores_to_dict(
                report.dimension_scores
            ),
            "risk_level_distribution": self._calc_risk_distribution(
                report.enhanced_components
            ),
            "findings": self._findings_to_list(report.all_findings),
            "components": self._components_to_list(
                report.enhanced_components
            ),
            "sbom": report.sbom_entries,
            "executive_summary": report.executive_summary,
            "compliance_results": report.compliance_results,
        }

    def _dimension_scores_to_dict(self, ds: Any) -> dict[str, float]:
        """将维度评分转为字典。

        Args:
            ds: DimensionScores 对象

        Returns:
            维度评分字典
        """
        result = {
            "vulnerability_density": ds.vulnerability_density,
            "exploit_difficulty": ds.exploit_difficulty,
            "malicious_risk": ds.malicious_risk,
            "license_risk": ds.license_risk,
            "source_risk": ds.source_risk,
            "version_policy": ds.version_policy,
        }
        # 新增字段
        if hasattr(ds, "deprecated"):
            result["deprecated"] = ds.deprecated
        return result

    def _findings_to_list(
        self, findings: list[Finding]
    ) -> list[dict[str, Any]]:
        """将 Finding 列表转为序列化列表。

        Args:
            findings: Finding 列表

        Returns:
            可序列化的字典列表
        """
        # A-05：每条发现携带 schemaVersion——raw_json 是无约束 JSON 列，
        # 消费方（VEX/报告/前端）此前只能按约定字段考古；引擎载荷演化时
        # 无版本可判。1 = 当前契约：本函数产出的键集合。
        return [
            {
                "schemaVersion": 1,
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "category": f.category,
                "severity": f.severity,
                "description": f.description,
                "recommendation": f.recommendation,
                "extra_data": f.extra_data,
                "component_name": f.component_name,
                "component_version": f.component_version,
                "status": f.status,
            }
            for f in findings
        ]

    def _components_to_list(
        self, components: list[EnhancedComponent]
    ) -> list[dict[str, Any]]:
        """将增强组件列表转为序列化列表。

        Args:
            components: EnhancedComponent 列表

        Returns:
            可序列化的字典列表
        """
        return [
            {
                "name": ec.component.name,
                "vendor": ec.component.vendor,
                "version": ec.component.version,
                "language": ec.component.language,
                "purl": ec.component.purl,
                "license_name": ec.component.license_name,
                "license_spdx_id": ec.component.license_spdx_id,
                "paths": ec.component.paths,
                "risk_score": ec.risk_score,
                "risk_level": ec.risk_level,
                # G-05：精确版本升级建议随报告出（消费方：前端修复入口 / AI 草稿 / CI 门禁）
                "suggested_fix": ec.suggested_fix,
                "matched_vulnerabilities": [
                    self._vuln_to_dict(v)
                    for v in ec.matched_vulnerabilities
                ],
                "findings": self._findings_to_list(ec.findings),
            }
            for ec in components
        ]

    def _vuln_to_dict(self, vuln: Vulnerability) -> dict[str, Any]:
        """将漏洞转为字典。

        Args:
            vuln: Vulnerability 对象

        Returns:
            可序列化的字典
        """
        return {
            "id": vuln.id,
            "cve_id": vuln.cve_id,
            "cnnvd_id": vuln.cnnvd_id,
            "cnvd_id": vuln.cnvd_id,
            "name": vuln.name,
            "description": vuln.description,
            "suggestion": vuln.suggestion,
            "attack_type": vuln.attack_type,
            "security_level_id": vuln.security_level_id,
            "exploit_level_id": vuln.exploit_level_id,
            "source": vuln.source,
            "affected_version": vuln.affected_version,
        }

    def _calc_risk_distribution(
        self, components: list[EnhancedComponent]
    ) -> dict[str, int]:
        """计算各风险等级下的组件数量分布。

        Args:
            components: EnhancedComponent 列表

        Returns:
            各等级的组件数量映射
        """
        dist: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "safe": 0,
            "unknown": 0,
        }
        for ec in components:
            level = ec.risk_level or "unknown"
            if level in dist:
                dist[level] += 1
            else:
                dist[level] = 1
        return dist
