"""结果聚合与去重。

将 Trivy 等外部工具的扫描结果与 OpenSCA 原有的漏洞发现合并去重。
"""

import logging
import os
from typing import Any

logger = logging.getLogger(__name__)


class ResultMerger:
    """结果合并器。

    按 CVE ID 对多工具的漏洞发现进行去重合并。
    优先级：Trivy > OpenSCA（保留更高评分的版本）。
    """

    def merge_vulnerabilities(
        self,
        existing_vulns: list[dict[str, Any]],
        new_vulns: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """合并两批漏洞发现，按 CVE ID 去重。

        合并策略：
        1. 以 CVE ID 为唯一键
        2. 相同 CVE 时保留信息更丰富的版本
        3. 追加纯新增的发现

        Args:
            existing_vulns: 现有的漏洞列表（如 OpenSCA 的结果）
            new_vulns: 新发现的漏洞列表（如 Trivy 的结果）

        Returns:
            去重合并后的漏洞列表
        """
        merged: dict[str, dict[str, Any]] = {}

        # 先处理现有结果
        for vuln in existing_vulns:
            vuln_id = vuln.get("id", "")
            if vuln_id:
                merged[vuln_id] = vuln

        # 再处理新结果，相同 ID 时信息互补
        for vuln in new_vulns:
            vuln_id = vuln.get("id", "")
            if not vuln_id:
                # 无 ID 的发现直接追加
                merged[f"_nonid_{id(vuln)}"] = vuln
                continue

            if vuln_id not in merged:
                merged[vuln_id] = vuln
            else:
                # 已有记录，信息合并（新数据的非空字段补充到已有记录）
                existing = merged[vuln_id]
                for key in ["title", "description", "fixed_version", "cvss_score"]:
                    if not existing.get(key) and vuln.get(key):
                        existing[key] = vuln[key]
                # 标记来源为多源
                existing_sources = existing.get("_sources", [existing.get("source", "")])
                new_source = vuln.get("source", "")
                if new_source and new_source not in existing_sources:
                    existing_sources.append(new_source)
                existing["_sources"] = existing_sources
                existing["source"] = "+".join(existing_sources)

        return list(merged.values())

    def merge_to_findings(
        self,
        trivy_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 Trivy 发现转换为 Finding 对象。

        将 Trivy 的漏洞数据转换为系统中 Finding 模型格式，
        便于后续被 Pipeline 和 Report 消费。

        Args:
            trivy_findings: Trivy 发现的漏洞列表
            calculator: ScoreCalculator 实例

        Returns:
            Finding 模型对象列表
        """
        from opensca_scanner.core.models import Finding

        findings = []
        for item in trivy_findings:
            severity = item.get("severity", "medium")
            finding = Finding(
                rule_id=item.get("id", "TRIVY_UNKNOWN"),
                rule_name=f"Trivy: {item.get('package_name', '')}",
                category="vulnerability",
                severity=severity,
                description=(
                    f"[Trivy] {item.get('title', '')} - "
                    f"{item.get('package_name', '')}@{item.get('package_version', '')}"
                ),
                recommendation=(
                    f"升级 {item.get('package_name', '')} "
                    f"至 {item.get('fixed_version', '最新版本')}"
                ),
                extra_data={
                    "source": "trivy",
                    "cvss_score": item.get("cvss_score", 0.0),
                    "fixed_version": item.get("fixed_version", ""),
                    "pkg_path": item.get("pkg_path", ""),
                    "pkg_type": item.get("pkg_type", ""),
                    "references": item.get("references", []),
                    "base_score": calculator.risk_base_scores.get(
                        "vulnerability.cvss_7_9", 70
                    ),
                },
                component_name=item.get("package_name", ""),
                component_version=item.get("package_version", ""),
            )
            findings.append(finding)

        return findings

    def merge_to_findings_semgrep(
        self,
        semgrep_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 Semgrep 发现转换为 Finding 对象。

        Semgrep 是 SAST 工具，发现的是代码质量问题/安全漏洞，
        不同于 Trivy 的依赖漏洞。所以 category 是"code_quality"或"vulnerability"。

        Args:
            semgrep_findings: Semgrep 发现的列表
            calculator: ScoreCalculator 实例

        Returns:
            Finding 模型对象列表
        """
        from opensca_scanner.core.models import Finding

        findings = []
        for item in semgrep_findings:
            severity = item.get("severity", "medium")
            # 有 CVE 的算 vulnerability，否则算 code_quality
            category = "vulnerability" if item.get("cve") else "code_quality"

            finding = Finding(
                rule_id=item.get("id", "SEMGREP_UNKNOWN"),
                rule_name=f"Semgrep: {item.get('title', '')[:60]}",
                category=category,
                severity=severity,
                description=(
                    f"[Semgrep] {item.get('description', '')} - "
                    f"{item.get('file_path', '')}:{item.get('start_line', 0)}"
                ),
                recommendation=self._get_semgrep_recommendation(item),
                extra_data={
                    "source": "semgrep",
                    "file_path": item.get("file_path", ""),
                    "start_line": item.get("start_line", 0),
                    "end_line": item.get("end_line", 0),
                    "code_snippet": item.get("code_snippet", ""),
                    "fix": item.get("fix", ""),
                    "cve": item.get("cve", ""),
                    "references": item.get("references", []),
                    "base_score": calculator.risk_base_scores.get(
                        "vulnerability.cvss_7_9", 70
                    ),
                },
                component_name=os.path.basename(item.get("file_path", "")),
                component_version="",
            )
            findings.append(finding)

        return findings

    def _get_semgrep_recommendation(self, item: dict) -> str:
        """生成 Semgrep 发现修复建议。

        Args:
            item: Semgrep 发现条目

        Returns:
            修复建议文本
        """
        fix = item.get("fix", "")
        if fix:
            return f"建议修复代码: {fix[:200]}"
        return (
            f"请检查 {item.get('file_path', '')} 第 {item.get('start_line', 0)} 行的代码安全问题"
        )

    def merge_to_findings_depreach(
        self,
        depreach_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 DepReach 发现转换为 Finding 对象。

        DepReach 是 SCA + 可达性分析工具，发现的是依赖漏洞，
        但有独特的 reachability 分析，归类为 vulnerability。
        可达性信息存入 extra_data["reachability"]。

        Args:
            depreach_findings: DepReach 发现的漏洞列表
            calculator: ScoreCalculator 实例

        Returns:
            Finding 模型对象列表
        """
        from opensca_scanner.core.models import Finding

        findings = []
        for item in depreach_findings:
            severity = item.get("severity", "medium")
            pkg_name = item.get("package_name", "")
            pkg_version = item.get("package_version", "")
            reachability = item.get("reachability", {})
            is_reachable = self._is_depreach_reachable(reachability)

            # 生成描述，如果可达则标注
            desc_prefix = "[DepReach]"
            if is_reachable:
                desc_prefix = "[DepReach][REACHABLE]"

            description = (
                f"{desc_prefix} {item.get('description', '')[:200]} - "
                f"{pkg_name}@{pkg_version}"
            )

            finding = Finding(
                rule_id=item.get("id", "DEPREACH_UNKNOWN"),
                rule_name=f"DepReach: {pkg_name}",
                category="vulnerability",
                severity=severity,
                description=description,
                recommendation=(
                    f"升级 {pkg_name} {pkg_version} "
                    f"至 {item.get('fixed_version', '最新版本')}"
                ),
                extra_data={
                    "source": "depreach",
                    "cvss_score": item.get("cvss_score", 0.0),
                    "fixed_version": item.get("fixed_version", ""),
                    "purl": item.get("purl", ""),
                    "cwe": item.get("cwe", ""),
                    "reachability": reachability,
                    "is_reachable": is_reachable,
                    "references": item.get("references", []),
                    "base_score": calculator.risk_base_scores.get(
                        "vulnerability.cvss_7_9", 70
                    ),
                },
                component_name=pkg_name,
                component_version=pkg_version,
            )
            findings.append(finding)

        return findings

    def merge_to_findings_osvscanner(
        self,
        osvscanner_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 OSV-Scanner 发现转换为 Finding 对象。

        OSV-Scanner 是依赖漏洞扫描工具，有 call analysis 能力。
        有 call analysis 结果的发现会记录 is_called 状态。

        Args:
            osvscanner_findings: OSV-Scanner 发现的漏洞列表
            calculator: ScoreCalculator 实例

        Returns:
            Finding 模型对象列表
        """
        from opensca_scanner.core.models import Finding

        findings = []
        for item in osvscanner_findings:
            severity = item.get("severity", "medium")
            pkg_name = item.get("package_name", "")
            pkg_version = item.get("package_version", "")
            is_called = item.get("is_called", None)

            # 根据 call analysis 添加标记
            if is_called is True:
                desc_prefix = "[OSV-Scanner][CALLED]"
            elif is_called is False:
                desc_prefix = "[OSV-Scanner][NOT_CALLED]"
            else:
                desc_prefix = "[OSV-Scanner]"

            description = (
                f"{desc_prefix} {item.get('description', '')[:200]} - "
                f"{pkg_name}@{pkg_version}"
            )

            finding = Finding(
                rule_id=item.get("id", "OSVSCANNER_UNKNOWN"),
                rule_name=f"OSV-Scanner: {pkg_name}",
                category="vulnerability",
                severity=severity,
                description=description,
                recommendation=(
                    f"升级 {pkg_name} {pkg_version} "
                    f"至 {item.get('fixed_version', '最新版本')}"
                ),
                extra_data={
                    "source": "osv-scanner",
                    "cvss_score": item.get("cvss_score", 0.0),
                    "fixed_version": item.get("fixed_version", ""),
                    "ecosystem": item.get("ecosystem", ""),
                    "osv_id": item.get("osv_id", ""),
                    "is_called": is_called,
                    "references": item.get("references", []),
                    "base_score": calculator.risk_base_scores.get(
                        "vulnerability.cvss_7_9", 70
                    ),
                },
                component_name=pkg_name,
                component_version=pkg_version,
            )
            findings.append(finding)

        return findings

    def merge_to_findings_jelly(
        self,
        jelly_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 Jelly 发现转换为 Finding 对象。

        Jelly 是调用图 + 漏洞暴露分析工具，发现的是代码中的漏洞模式匹配位置。
        归类为 vulnerability，匹配位置信息存入 extra_data。

        Args:
            jelly_findings: Jelly 发现的漏洞匹配列表
            calculator: ScoreCalculator 实例

        Returns:
            Finding 模型对象列表
        """
        from opensca_scanner.core.models import Finding

        findings = []
        for item in jelly_findings:
            severity = item.get("severity", "medium")
            vuln_id = item.get("vuln_id", "")
            locations = item.get("locations", [])
            match_count = item.get("match_count", 0)
            file_name = item.get("file_name", "")

            description = (
                f"[Jelly] {item.get('description', '')} - "
                f"{match_count} 处匹配"
            )

            finding = Finding(
                rule_id=item.get("id", "JELLY_UNKNOWN"),
                rule_name=f"Jelly: {vuln_id}",
                category="vulnerability",
                severity=severity,
                description=description,
                recommendation=(
                    f"请审查 {file_name} 中的 {vuln_id} 漏洞匹配"
                ),
                extra_data={
                    "source": "jelly",
                    "vuln_id": vuln_id,
                    "locations": locations,
                    "match_count": match_count,
                    "file_name": file_name,
                    "base_score": calculator.risk_base_scores.get(
                        "vulnerability.cvss_7_9", 70
                    ),
                },
                component_name=file_name.split("/")[-1] if file_name else "",
                component_version="",
            )
            findings.append(finding)

        return findings

    def _is_depreach_reachable(self, reachability: dict) -> bool:
        """判断 DepReach 发现是否可达。

        Args:
            reachability: reachability 字典

        Returns:
            True 如果至少有一个可达路径
        """
        if not reachability or not isinstance(reachability, dict):
            return False
        for info in reachability.values():
            if isinstance(info, dict) and info.get("is_reachable"):
                return True
        return False
