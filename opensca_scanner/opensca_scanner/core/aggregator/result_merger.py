"""结果聚合与去重。

将 Trivy 等外部工具的扫描结果与 OpenSCA 原有的漏洞发现合并去重。
"""

import logging
import os
import re
from typing import Any

from opensca_scanner.core.evidence_paths import public_path

logger = logging.getLogger(__name__)

SEVERITY_LEVELS = {"critical", "high", "medium", "low", "info"}

# 中文等级 → 等级（部分引擎/历史数据返回中文）
SEVERITY_CN = {"极危": "critical", "高危": "high", "中危": "medium", "低危": "low", "信息": "info"}


def normalize_severity(value: Any) -> str:
    """把严重程度归一成等级（critical/high/medium/low/info）。

    为什么需要：OSV-Scanner / DepReach 的结果里 severity 有时是 CVSS 分值（如 9.8），
    直接入库会让「严重程度」列显示成数字、统计卡与严重程度筛选全部失真（实测约一半数据受影响）。
    分值按通用分段映射（与 trivy_engine 的口径保持一致）：
    >=9.0 critical / >=7.0 high / >=4.0 medium / >0 low。

    Args:
        value: 引擎给出的严重程度（可能为等级、中文、CVSS 分值或空）

    Returns:
        标准等级；无法识别时原样返回（不猜）
    """
    if value is None:
        return "medium"
    text = str(value).strip()
    if not text:
        return "medium"
    lowered = text.lower()
    if lowered in SEVERITY_LEVELS:
        return lowered
    if text in SEVERITY_CN:
        return SEVERITY_CN[text]
    try:
        score = float(text)
    except ValueError:
        return lowered
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def upgrade_recommendation(pkg_name: str, fixed_version: Any, pkg_version: str = "") -> str:
    """生成升级建议文案。

    为什么不用 {@code item.get('fixed_version', '最新版本')}：字典默认值只兜住“键不存在”，
    兜不住“键在但值是空串”——OSV / Trivy 大量发现正是后者（实测 finding 537：component
    react-router 6.30.4，fixed_version=""），渲染出来就是“升级 react-router 6.30.4 至 ”
    这种没有宾语的半截话；AI 助手只能据实回答“目标版本为空，无法确定应升级到哪个版本”。
    旧默认值“最新版本”更糟：它把一个**未知**说成了“最新”，属于凭空断言。

    修法：显式判空；上游没给版本号时输出一句完整、可执行的下一步，而不是留白。
    """
    target = str(fixed_version or "").strip()
    head = f"升级 {pkg_name} {pkg_version}".strip() if pkg_version else f"升级 {pkg_name}"
    if target:
        return f"{head} 至 {target}"
    return f"{head} 至上游修复版本（上游未提供版本号，请查该组件对应 advisory / CHANGELOG 确认）"


class ResultMerger:
    """结果合并器。

    按 CVE ID 对多工具的漏洞发现进行去重合并。
    优先级：Trivy > OpenSCA（保留更高评分的版本）。
    """

    # ──────────────────────────────────────────
    # P1.1 — Finding 级别去重
    # ──────────────────────────────────────────

    def deduplicate_findings(
        self,
        findings: list[Any],
        strategy: str = "standard",
    ) -> list[Any]:
        """对 Finding 列表去重。

        去重键：(rule_id, component_name, component_version)。
        多引擎扫描时，同一漏洞可能被 Trivy / OSV-Scanner / DepReach 多次报告，
        此函数避免同一 finding 在 EnhancedComponent.findings 中重复出现。

        策略:
        - standard: 后胜出 + 信息补充（默认）
          新 finding 覆盖旧 finding，但保留旧 finding 中非空而新 finding 为空的字段。
          多来源用 "+" 连接。
        - aggressive: 后胜出 + CVSS 降级时保留更高分
          在 standard 基础上，extra_data.cvss_score 取更高值。
        - minimal: 仅按 key 去重，不做信息合并（最先出现的保留）。

        Args:
            findings: Finding 对象列表
            strategy: 去重策略，可选 "standard" / "aggressive" / "minimal"

        Returns:
            去重后的 Finding 列表
        """
        from opensca_scanner.core.models import Finding

        deduped: dict[str, Finding] = {}

        for finding in findings:
            # 位置维度参与去重键：SAST/密钥/DAST 的 component_name 是文件名 basename 或 source、
            # 版本为空，同规则多位置命中（同文件多行、不同目录同名文件、不同 URL）不能被合并。
            extra = finding.extra_data if isinstance(finding.extra_data, dict) else {}
            location = "|".join(
                str(extra.get(k, ""))
                for k in ("file_path", "start_line", "line", "end_line", "url", "endpoint")
            )
            key = (
                f"{finding.rule_id}|"
                f"{finding.component_name}|"
                f"{finding.component_version}|"
                f"{location}"
            )

            if key not in deduped:
                deduped[key] = finding
                continue

            existing = deduped[key]

            if strategy == "minimal":
                # minimal 策略：不做合并，保留最先出现的
                continue

            # 后胜出：以新 finding 为基础构建合并结果
            merged = Finding(
                rule_id=finding.rule_id,
                rule_name=finding.rule_name,
                category=finding.category,
                severity=finding.severity,
                description=finding.description,
                recommendation=finding.recommendation,
                extra_data=dict(finding.extra_data),
                component_name=finding.component_name,
                component_version=finding.component_version,
            )

            # 保留旧 finding 中非空而新 finding 为空的字段
            for attr in ["rule_name", "description", "severity", "recommendation"]:
                old_val = getattr(existing, attr, None)
                new_val = getattr(finding, attr, None)
                if old_val and not new_val:
                    setattr(merged, attr, old_val)

            # Aggressive 策略：CVSS 降级时保留更高分
            if strategy == "aggressive":
                old_cvss = existing.extra_data.get("cvss_score", 0) or 0
                new_cvss = finding.extra_data.get("cvss_score", 0) or 0
                if old_cvss > new_cvss:
                    merged.extra_data["cvss_score"] = old_cvss

            # 来源标记合并（用 "+" 连接多来源）
            existing_sources = existing.extra_data.get("source", "") or ""
            new_source = finding.extra_data.get("source", "") or ""
            sources_set: set[str] = set()
            for s in existing_sources.split("+"):
                if s.strip():
                    sources_set.add(s.strip())
            for s in new_source.split("+"):
                if s.strip():
                    sources_set.add(s.strip())
            if sources_set:
                merged.extra_data["source"] = "+".join(sorted(sources_set))

            deduped[key] = merged

        return list(deduped.values())

    # ──────────────────────────────────────────
    # P1.2 — 跨引擎 CVE / GHSA 关联
    # ──────────────────────────────────────────

    @staticmethod
    def _extract_cve_from_description(text: str) -> str:
        """从文本中提取 CVE ID。

        Args:
            text: 描述文本

        Returns:
            提取到的 CVE ID，未找到时返回空字符串
        """
        if not text:
            return ""
        match = re.search(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE)
        return match.group(0).upper() if match else ""

    # ──────────────────────────────────────────
    # 以下为原始合并方法
    # ──────────────────────────────────────────

    def merge_vulnerabilities(
        self,
        existing_vulns: list[dict[str, Any]],
        new_vulns: list[dict[str, Any]],
        strategy: str = "standard",
    ) -> list[dict[str, Any]]:
        """合并两批漏洞发现，按 CVE ID / GHSA 关联去重。

        合并策略：
        1. 以 CVE ID（或 GHSA ID）为唯一键
        2. 相同 CVE 时保留信息更丰富的版本
        3. 追加纯新增的发现
        4. GHSA ↔ CVE 关联引擎发现视为同一漏洞合并

        Args:
            existing_vulns: 现有的漏洞列表（如 OpenSCA 的结果）
            new_vulns: 新发现的漏洞列表（如 Trivy 的结果）
            strategy: 去重策略（"standard" / "aggressive" / "minimal"）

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

        # P1.2 — 跨引擎 CVE / GHSA 关联
        # 如果 engine A 报告了 CVE-XXXX，engine B 报告了 GHSA-xxxx（描述中包含该 CVE），
        # 视为同一漏洞并合并信息。
        ghsa_to_cve: dict[str, str] = {}
        cve_to_ghsa: dict[str, list[str]] = {}
        for vuln_id in list(merged.keys()):
            if vuln_id.startswith("GHSA-"):
                vuln = merged[vuln_id]
                cve_id = self._extract_cve_from_description(
                    vuln.get("description", "") + " " + vuln.get("title", "")
                )
                if cve_id and cve_id in merged:
                    ghsa_to_cve[vuln_id] = cve_id
                    cve_to_ghsa.setdefault(cve_id, []).append(vuln_id)

        for ghsa_id, cve_id in ghsa_to_cve.items():
            # 将 GHSA 漏洞信息合并到 CVE 漏洞中
            cve_vuln = merged[cve_id]
            ghsa_vuln = merged.pop(ghsa_id)

            for key in ["title", "description", "fixed_version", "cvss_score"]:
                if not cve_vuln.get(key) and ghsa_vuln.get(key):
                    cve_vuln[key] = ghsa_vuln[key]
                elif strategy == "aggressive" and key == "cvss_score":
                    # aggressive 策略：保留更高分
                    old_score = cve_vuln.get("cvss_score", 0) or 0
                    new_score = ghsa_vuln.get("cvss_score", 0) or 0
                    if new_score > old_score:
                        cve_vuln[key] = new_score

            # 合并来源
            cve_sources = cve_vuln.get("_sources", [cve_vuln.get("source", "")])
            ghsa_source = ghsa_vuln.get("source", "")
            if ghsa_source and ghsa_source not in cve_sources:
                cve_sources.append(ghsa_source)
            cve_vuln["_sources"] = cve_sources
            cve_vuln["source"] = "+".join(cve_sources)

            # 记录关联的 GHSA ID
            cve_vuln["linked_ghsa_ids"] = cve_to_ghsa.get(cve_id, [])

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
                    upgrade_recommendation(
                        item.get("package_name", ""), item.get("fixed_version", "")
                    )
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
                    f"{public_path(item.get('file_path', ''))}:{item.get('start_line', 0)}"
                ),
                recommendation=self._get_semgrep_recommendation(item),
                extra_data={
                    "source": "semgrep",
                    "file_path": public_path(item.get("file_path", "")),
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
                    upgrade_recommendation(pkg_name, item.get("fixed_version", ""), pkg_version)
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
                    upgrade_recommendation(pkg_name, item.get("fixed_version", ""), pkg_version)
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

    def merge_to_findings_dast(
        self,
        dast_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 DAST 发现转换为 Finding 对象。"""
        return self.merge_external_findings(
            dast_findings,
            source="dast",
            category="dynamic_security",
            default_rule="DAST_UNKNOWN",
            calculator=calculator,
        )

    def merge_to_findings_iast(
        self,
        iast_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 IAST 发现转换为 Finding 对象。"""
        return self.merge_external_findings(
            iast_findings,
            source="iast",
            category="runtime_security",
            default_rule="IAST_UNKNOWN",
            calculator=calculator,
        )

    def merge_to_findings_fuzzing(
        self,
        fuzzing_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 Fuzzing 发现转换为 Finding 对象。"""
        return self.merge_external_findings(
            fuzzing_findings,
            source="fuzzing",
            category="fuzzing",
            default_rule="FUZZ_UNKNOWN",
            calculator=calculator,
        )

    def merge_to_findings_secret(
        self,
        secret_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将敏感信息发现转换为 Finding 对象。"""
        return self.merge_external_findings(
            secret_findings,
            source="secret",
            category="secret",
            default_rule="SECRET_UNKNOWN",
            calculator=calculator,
        )

    def merge_to_findings_provenance(
        self,
        provenance_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将来源证明检查发现转换为 Finding 对象。"""
        return self.merge_external_findings(
            provenance_findings,
            source="provenance",
            category="provenance",
            default_rule="PROVENANCE_UNKNOWN",
            calculator=calculator,
        )

    def merge_to_findings_cicd(
        self,
        cicd_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将 CI/CD 工作流安全发现（zizmor 的 SARIF）转换为 Finding 对象。"""
        return self.merge_external_findings(
            cicd_findings,
            source="zizmor",
            category="cicd",
            default_rule="CICD_UNKNOWN",
            calculator=calculator,
        )

    def merge_external_findings(
        self,
        raw_findings: list[dict[str, Any]],
        source: str,
        category: str,
        default_rule: str,
        calculator,
    ) -> list[Any]:
        """通用外部发现转换器，供插件式检测引擎复用。"""
        from opensca_scanner.core.models import Finding

        findings = []
        for item in raw_findings:
            severity = item.get("severity", "medium")
            rule_id = item.get("id") or item.get("rule_id") or default_rule
            title = item.get("title") or item.get("name") or rule_id
            file_path = item.get("file_path", item.get("target", item.get("url", "")))
            description = item.get("description", "")
            if file_path:
                description = f"{description} ({file_path})" if description else file_path
            extra = {
                **item.get("extra_data", {}),
                "source": item.get("source", source),
                "file_path": item.get("file_path", ""),
                "endpoint": item.get("endpoint", item.get("url", "")),
                "evidence": item.get("evidence", {}),
                "target": item.get("target", ""),
                "base_score": calculator.risk_base_scores.get(
                    "vulnerability.cvss_7_9",
                    70,
                ),
            }
            finding = Finding(
                rule_id=rule_id,
                rule_name=f"{source}: {title}"[:120],
                category=item.get("category", category),
                severity=severity,
                description=description or title,
                recommendation=self._external_recommendation(source, item),
                extra_data=extra,
                component_name=os.path.basename(file_path) if file_path else source,
                component_version="",
            )
            findings.append(finding)
        return findings

    @staticmethod
    def _external_recommendation(source: str, item: dict[str, Any]) -> str:
        if item.get("recommendation"):
            return item["recommendation"]
        if source == "secret":
            return "立即移除仓库中的敏感信息，轮换相关密钥，并补充提交前密钥扫描。"
        if source == "provenance":
            return "补充构建来源证明、签名和制品摘要绑定，纳入交付证据包。"
        if source == "fuzzing":
            return "补充 fuzz target、语料和崩溃复现用例，并纳入 CI 回归。"
        if source == "iast":
            return "结合运行时调用链复核风险路径，并在目标环境验证修复效果。"
        if source == "dast":
            return "按动态扫描证据复现漏洞，修复后重新执行 DAST 验证。"
        return "请结合检测证据复核并制定修复措施。"

    def merge_to_findings_license_header(
        self,
        header_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将许可证头匹配（CodeClone 引擎的诊断输出）转换为 license 类别发现。

        FP-CLONE-01（2026-12-16）：许可证头引用不是代码克隆——此前它们以
        license_header match_type 混入 code_clone 类别，真实数据里刷出 150 条
        CODE_CLONE_MPL_2_0 medium 噪声。现在只有显式 opt-in 的诊断模式才会
        产出这类结果，且统一改判为 license 类别，rule_id 前缀 LICENSE_HEADER_
        （component_name 大写化，与旧 CODE_CLONE_ 规则 id 不重叠——retest 语义：
        旧 CODE_CLONE_MPL_2_0 行保留其历史，新发现走新 rule id）。

        Args:
            header_findings: scancode_engine 产出的 license_header 匹配列表
            calculator: ScoreCalculator 实例

        Returns:
            Finding 模型对象列表
        """
        from opensca_scanner.core.models import Finding

        findings = []
        for item in header_findings:
            license_name = item.get("component_name", "unknown")
            file_path = item.get("file_path", "")
            confidence = item.get("confidence", 0.6)
            findings.append(
                Finding(
                    rule_id=(
                        "LICENSE_HEADER_"
                        + license_name.upper().replace("-", "_").replace(".", "_")
                    ),
                    rule_name=f"LicenseHeader: {license_name}",
                    category="license",
                    severity="info",
                    description=(
                        f"[LicenseHeader] 源文件头包含 {license_name} 许可证引用"
                        f"（诊断输出，合规结论以 licenseCheck 为准）"
                    ),
                    recommendation=(
                        f"文件 {file_path} 含 {license_name} 许可证头。"
                        f"请确认该许可证已进入合规评估；本条仅提示引用位置。"
                    ),
                    extra_data={
                        "source": "code-clone",
                        "match_type": "license_header",
                        "confidence": confidence,
                        "file_path": file_path,
                        "evidence": item.get("evidence", ""),
                        "license_component": license_name,
                        "base_score": calculator.risk_base_scores.get(
                            "vulnerability.cvss_7_9", 70
                        ),
                    },
                    component_name=os.path.basename(file_path) if file_path else license_name,
                    component_version="",
                )
            )
        return findings

    def merge_to_findings_code_clone(
        self,
        clone_findings: list[dict[str, Any]],
        calculator,
    ) -> list[Any]:
        """将代码克隆检测发现转换为 Finding 对象。

        代码克隆检测归类为 code_clone 类别，
        记录克隆组件名称、匹配类型、文件路径和置信度。

        FP-CLONE-01：license_header 匹配不再走本方法（见
        merge_to_findings_license_header）；match_type 为 license_header 的
        输入在此按防御性编程原则跳过并告警，防止旧调用点复活。

        Args:
            clone_findings: 代码克隆检测发现的列表
            calculator: ScoreCalculator 实例

        Returns:
            Finding 模型对象列表
        """
        from opensca_scanner.core.models import Finding

        findings = []
        for item in clone_findings:
            component_name = item.get("component_name", "unknown")
            component_version = item.get("component_version", "")
            match_type = item.get("match_type", "unknown")
            confidence = item.get("confidence", 0.5)
            file_path = item.get("file_path", "")
            evidence = item.get("evidence", "")

            # FP-CLONE-01：许可证头匹配不属于克隆发现，防御性跳过（正常流
            # 已在 CodeCloneStage.merge 分流到 merge_to_findings_license_header）
            if match_type == "license_header":
                logger.warning(
                    "merge_to_findings_code_clone 收到 license_header 项，已跳过: %s",
                    file_path,
                )
                continue

            # 根据匹配类型和置信度确定严重级别
            severity = self._code_clone_severity(match_type, confidence)

            description = (
                f"[CodeClone] {item.get('description', '')}"
            )

            finding = Finding(
                rule_id=f"CODE_CLONE_{component_name.upper().replace('-', '_').replace('.', '_')}",
                rule_name=f"CodeClone: {component_name}",
                category="code_clone",
                severity=severity,
                description=description,
                recommendation=self._code_clone_recommendation(
                    component_name, component_version, match_type
                ),
                extra_data={
                    "source": "code-clone",
                    "match_type": match_type,
                    "confidence": confidence,
                    "file_path": file_path,
                    "evidence": evidence,
                    "clone_component": component_name,
                    "clone_version": component_version,
                    "base_score": calculator.risk_base_scores.get(
                        "vulnerability.cvss_7_9", 70
                    ),
                },
                component_name=os.path.basename(file_path) if file_path else component_name,
                component_version=component_version,
            )
            findings.append(finding)

        return findings

    @staticmethod
    def _code_clone_severity(match_type: str, confidence: float) -> str:
        """根据克隆检测匹配类型和置信度确定严重级别。"""
        # 许可证冲突 = medium
        if match_type == "license" or match_type == "license_header":
            return "medium"
        # 外部指纹匹配 = 高置信度 medium, 低置信度 low
        if match_type == "minhash_fingerprint":
            return "medium" if confidence >= 0.7 else "low"
        # 包引用 = high 如果明确匹配了版本
        if match_type.startswith("package_ref"):
            return "medium"
        # 项目内克隆 = info
        if match_type == "intra_project_clone":
            return "info"
        return "medium"

    @staticmethod
    def _code_clone_recommendation(
        component_name: str, version: str, match_type: str
    ) -> str:
        """生成代码克隆修复建议。"""
        if match_type == "license" or match_type == "license_header":
            return (
                f"代码中包含 {component_name} 许可证引用，"
                f"请确认该组件是否已声明为依赖，并检查许可证合规性。"
            )
        if match_type == "minhash_fingerprint":
            if version:
                return (
                    f"代码片段与 {component_name}@{version} 高度相似，"
                    f"建议声明为正式依赖并移除重复代码。"
                )
            return (
                f"代码片段与 {component_name} 高度相似，"
                f"建议确认是否使用了该组件并正确声明依赖。"
            )
        if match_type.startswith("package_ref"):
            if version:
                return (
                    f"检测到 {component_name}@{version} 包引用，"
                    f"建议通过包管理器统一管理依赖版本。"
                )
            return (
                f"检测到 {component_name} 包引用，"
                f"建议通过包管理器声明依赖。"
            )
        return "请审查代码克隆情况，确认是否需要提取为公共模块。"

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

