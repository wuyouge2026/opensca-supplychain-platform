"""HTML 报告渲染器（按文档规范重写）。

使用 Jinja2 单模板 + TailwindCSS + ECharts 生成单页报告。
评分方向：0-100，越高越危险。
"""

import logging
import os
import shutil
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from opensca_scanner.core.models import Report
from opensca_scanner.core.report.renderer import ReportRenderer

logger = logging.getLogger(__name__)


class HTMLRenderer(ReportRenderer):
    """HTML 报告渲染器（按文档规范重写）。"""

    def __init__(self, template_dir: str = "", template_name: str = "report.html"):
        self.template_dir = (
            template_dir
            or os.path.join(os.path.dirname(__file__), "..", "..", "templates")
        )
        self.template_name = template_name

    def render(self, report: Report, output_path: str) -> str:
        """渲染 HTML 报告。"""

        # autoescape 必须显式打开：报告模板会插入被扫描项目的项目名/组件名等外部字符串，
        # Jinja2 默认 autoescape=False，不打开即形成报告的存储型 XSS
        env = Environment(
            loader=FileSystemLoader(self.template_dir),
            autoescape=select_autoescape(["html", "htm", "xml"]),
        )
        template = env.get_template(self.template_name)

        # 构建基础上下文
        context = self._build_context(report)

        # 如果使用 evaluation 模板，增加额外的上下文
        if "evaluation" in self.template_name:
            extra = self._build_evaluation_context(report)
            context.update(extra)

        html = template.render(**context)

        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(html, encoding="utf-8")
        self._copy_assets(output.parent)
        return str(output.resolve())

    def _copy_assets(self, destination: Path) -> None:
        """把报告本地静态资源（ECharts 等）复制到报告目录。

        模板通过相对路径引用 ``assets/``：报告连同该目录一起交付即可完全离线打开，
        不再向 CDN 发起请求（审计 P2-8）。

        Args:
            destination: 报告所在目录。
        """
        assets_dir = Path(self.template_dir) / "assets"
        if not assets_dir.is_dir():
            return
        try:
            shutil.copytree(assets_dir, destination / "assets", dirs_exist_ok=True)
        except OSError as exc:  # pragma: no cover - 仅在文件系统异常时触发
            logger.warning("复制报告静态资源失败，报告图表可能无法渲染: %s", exc)

    def _build_context(self, report: Report) -> dict:
        """构建模板上下文。"""
        from opensca_scanner.core.scoring.calculator import (
            get_severity_label,
            get_severity_label_cn,
        )

        # 统计各等级组件数量
        severity_counts = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "None": 0,
        }
        for ec in report.enhanced_components:
            level = get_severity_label(ec.risk_score)
            severity_counts[level] = severity_counts.get(level, 0) + 1

        # 构建组件列表
        components = []
        for ec in report.enhanced_components:
            findings_list = []
            for f in ec.findings:
                findings_list.append(
                    {
                        "rule_id": f.rule_id,
                        "base_score": f.extra_data.get("base_score", 0),
                        "description": f.description,
                        "recommendation": f.recommendation,
                        "severity": f.severity,
                    }
                )
            level = get_severity_label(ec.risk_score)
            components.append(
                {
                    "name": ec.component.name,
                    "version": ec.component.version,
                    "language": ec.component.language,
                    "license_name": ec.component.license_name
                    or ec.component.license_spdx_id,
                    "ecosystem": ec.component.language,
                    "risk_score": ec.risk_score,
                    "severity": level,
                    "severity_cn": get_severity_label_cn(ec.risk_score),
                    "findings": findings_list,
                }
            )

        # 构建修复建议（按优先级排序）
        recommendations = []
        for ec in report.enhanced_components:
            for f in ec.findings:
                base_score = f.extra_data.get("base_score", 0)
                if base_score >= 85:
                    priority = "P0"
                elif base_score >= 65:
                    priority = "P1"
                elif base_score >= 40:
                    priority = "P2"
                else:
                    priority = "P3"

                recommendations.append(
                    {
                        "priority": priority,
                        "component": f"{ec.component.name}@{ec.component.version}",
                        "issue": f.description,
                        "suggestion": f.recommendation,
                    }
                )
        recommendations.sort(
            key=lambda r: ["P0", "P1", "P2", "P3"].index(r["priority"])
        )

        # 计算维度得分（用于雷达图）
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        calc = ScoreCalculator()
        dim_scores = calc.calculate_dimension_scores(report.all_findings)

        # 从 DimensionScores 模型获取值并合并
        ds = report.dimension_scores
        dim_scores["malicious"] = (
            dim_scores.get("malicious", 0.0) or ds.malicious_risk
        )
        dim_scores["vulnerability"] = (
            dim_scores.get("vulnerability", 0.0) or ds.vulnerability_density
        )
        dim_scores["source_risk"] = (
            dim_scores.get("source_risk", 0.0) or ds.source_risk
        )
        dim_scores["version_policy"] = (
            dim_scores.get("version_policy", 0.0) or ds.version_policy
        )
        dim_scores["license"] = (
            dim_scores.get("license", 0.0) or ds.license_risk
        )
        # 利用优先级（问题清单第 6 项）：此前模型里恒 0，现随 KEV/EPSS 变化
        dim_scores["exploit"] = (
            dim_scores.get("exploit", 0.0) or ds.exploit_difficulty
        )

        # 构建 SBOM 数据
        sbom_entries = report.sbom_entries or []

        # 构建许可证分析数据
        license_analysis = []
        has_any_license_data = False
        for ec in report.enhanced_components:
            comp = ec.component
            license_spdx = comp.license_spdx_id or ""
            license_name = comp.license_name or ""
            if license_spdx or license_name:
                has_any_license_data = True

            # 过滤该组件下 category == "license" 的发现项
            license_findings = [
                {
                    "rule_id": f.rule_id,
                    "description": f.description,
                    "recommendation": f.recommendation,
                    "severity": f.severity,
                }
                for f in ec.findings
                if f.category == "license"
            ]

            if license_findings:
                status = "violation"
            elif license_spdx or license_name:
                status = "compliant"
            else:
                status = "unknown"

            license_analysis.append(
                {
                    "component_name": comp.name,
                    "version": comp.version,
                    "license_name": license_name,
                    "license_spdx_id": license_spdx,
                    "status": status,
                    "findings": license_findings,
                }
            )

        return {
            "project_name": report.project_name,
            "project_score": report.overall_score,
            "project_severity": get_severity_label(report.overall_score),
            "project_severity_label": get_severity_label_cn(
                report.overall_score
            ),
            "generated_at": report.scan_time.strftime("%Y-%m-%d %H:%M:%S")
            if report.scan_time
            else "",
            "target_path": report.project_name,
            "engine_version": report.engine_version,
            "tool_name": report.tool_name or "opensca-scanner",
            "summary": {
                "total_components": report.total_components,
                "total_findings": len(report.all_findings),
                "critical_count": severity_counts.get("Critical", 0),
                "high_count": severity_counts.get("High", 0),
                "medium_count": severity_counts.get("Medium", 0),
                "low_count": severity_counts.get("Low", 0),
                "none_count": severity_counts.get("None", 0),
            },
            "components": components,
            "recommendations": recommendations,
            "radar_dimension_scores": [
                dim_scores.get(d, 0)
                for d in [
                    "malicious",
                    "vulnerability",
                    "source_risk",
                    "version_policy",
                    "license",
                    "deprecated",
                    "exploit",
                ]
            ],
            "vulnerability_db_date": "",
            "conclusion_text": self._build_conclusion_text(
                report, severity_counts
            ),
            "sbom_entries": sbom_entries,
            "license_analysis": license_analysis,
            "has_any_license_data": has_any_license_data,
            # P2 深度分析集成字段
            "executive_summary": report.executive_summary,
            "compliance_results": report.compliance_results,
        }

    def _build_evaluation_context(self, report: Report) -> dict:
        """构建评估报告模板的额外上下文。"""
        # 1. 可达性分析数据
        reachability_findings = []
        for f in report.all_findings:
            source = f.extra_data.get("source", "")
            if source in ("depreach", "osv-scanner"):
                is_reachable = self._check_reachability(f)
                call_path_summary = ""
                if source == "depreach":
                    reach_data = f.extra_data.get("reachability", {})
                    if isinstance(reach_data, dict):
                        call_paths = []
                        for info in reach_data.values():
                            if isinstance(info, dict) and info.get("call_path"):
                                call_paths.append(info.get("call_path", ""))
                        call_path_summary = " -> ".join(call_paths[:3])
                reachability_findings.append({
                    "vuln_id": f.rule_id,
                    "package": f.component_name,
                    "version": f.component_version,
                    "source": source,
                    "severity": f.severity,
                    "is_reachable": is_reachable,
                    "description": f.description,
                    "call_path_summary": call_path_summary,
                })

        # 2. 等保合规映射数据
        try:
            from opensca_scanner.core.compliance.checker import ComplianceChecker

            checker = ComplianceChecker()
            raw_compliance = checker.check(report.all_findings)

            # 映射到模板期望的字段名
            compliance_items = []
            for item in raw_compliance:
                # 构建 result 和 evidence
                if item["evaluation_items"]:
                    result = "；".join(item["evaluation_items"])
                else:
                    result = item["description"]
                evidence = "；".join(item["matched_rules"]) if item["matched_rules"] else "无匹配规则"

                compliance_items.append({
                    "id": item["id"],
                    "name": item["name"],
                    "result": result,
                    "evidence": f"匹配规则: {evidence}",
                    "status": item["status"],
                })
        except Exception as e:
            logger.warning(f"等保合规检查失败: {e}")
            compliance_items = []

        # 合规统计
        compliance_summary = {
            "compliant": sum(1 for c in compliance_items if c["status"] == "符合"),
            "partial": sum(1 for c in compliance_items if c["status"] == "部分符合"),
            "non_compliant": sum(1 for c in compliance_items if c["status"] == "不符合"),
            "not_applicable": sum(1 for c in compliance_items if c["status"] == "未覆盖"),
        }

        # 3. 二进制扫描数据
        binary_scans = []
        seen_targets = set()
        for f in report.all_findings:
            src = f.extra_data.get("source", "")
            if src == "trivy":
                target = f.extra_data.get("target_name", f.component_name)
                if target not in seen_targets:
                    seen_targets.add(target)
                    scan_type = f.extra_data.get("scan_type", "fs")
                    # 收集同目标的所有漏洞
                    details = [
                        f2 for f2 in report.all_findings
                        if f2.extra_data.get("source") == "trivy"
                        and f2.extra_data.get("target_name", f2.component_name) == target
                    ]
                    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
                    detail_list = []
                    for d in details:
                        sev = (d.extra_data.get("severity") or d.severity).upper()
                        if sev in severity_counts:
                            severity_counts[sev] += 1
                        detail_list.append({
                            "cve": d.rule_id,
                            "pkg_name": d.component_name,
                            "installed_version": d.component_version,
                            "severity": sev,
                        })
                    binary_scans.append({
                        "target": target,
                        "scan_type": "image" if scan_type == "image" else "fs",
                        "total_vulns": len(details),
                        "critical_count": severity_counts.get("CRITICAL", 0),
                        "high_count": severity_counts.get("HIGH", 0),
                        "medium_count": severity_counts.get("MEDIUM", 0),
                        "low_count": severity_counts.get("LOW", 0),
                        "details": detail_list,
                    })

        # 4. 构建全量风险列表
        all_risk_items = []
        for ec in report.enhanced_components:
            for f in ec.findings:
                base_score = f.extra_data.get("base_score", 0)
                if base_score >= 85:
                    priority = "P0"
                elif base_score >= 65:
                    priority = "P1"
                elif base_score >= 40:
                    priority = "P2"
                else:
                    priority = "P3"

                # 检查可达性
                src = f.extra_data.get("source", "")
                is_reachable = None
                if src in ("depreach", "osv-scanner"):
                    is_reachable = self._check_reachability(f)

                all_risk_items.append({
                    "priority": priority,
                    "severity": f.severity,
                    "component": f"{ec.component.name}@{ec.component.version}",
                    "description": f.description,
                    "recommendation": f.recommendation,
                    "source": src or "opensca",
                    "is_reachable": is_reachable,
                    "base_score": base_score,
                })

        # 按严重程度排序
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "none": 5}
        all_risk_items.sort(key=lambda x: sev_order.get(x["severity"], 99))

        # 5. 执行摘要
        try:
            from opensca_scanner.core.nlp.summarizer import RiskSummarizer
            summarizer = RiskSummarizer()
            exec_summary = summarizer.generate_executive_summary(report, top_n=3)

            executive_summary_text = exec_summary["summary"]
            top_risks = exec_summary["top_risks"]
            recommendations = exec_summary["recommendations"]
        except Exception as e:
            logger.warning(f"生成执行摘要失败: {e}")
            executive_summary_text = ""
            top_risks = []
            recommendations = []

        return {
            "reachability_findings": reachability_findings,
            "reachability_stats": {
                "total": len(reachability_findings),
                "reachable": sum(1 for r in reachability_findings if r["is_reachable"] is True),
                "not_reachable": sum(1 for r in reachability_findings if r["is_reachable"] is False),
                "unknown": sum(1 for r in reachability_findings if r["is_reachable"] is None),
            },
            "compliance_items": compliance_items,
            "compliance_summary": compliance_summary,
            "binary_scans": binary_scans,
            "all_risk_items": all_risk_items,
            "executive_summary_text": executive_summary_text,
            "top_risks": top_risks,
            "recommendations": recommendations,
        }

    def _check_reachability(self, finding) -> bool | None:
        """检查 finding 的可达性状态。"""
        source = finding.extra_data.get("source", "")
        if source == "depreach":
            reachability = finding.extra_data.get("reachability", {})
            if isinstance(reachability, dict):
                for info in reachability.values():
                    if isinstance(info, dict) and info.get("is_reachable"):
                        return True
                return False if reachability else None
        elif source == "osv-scanner":
            return finding.extra_data.get("is_called", None)
        return None

    def _build_conclusion_text(self, report: Report, counts: dict) -> str:
        """构建一句话结论。"""
        from opensca_scanner.core.scoring.calculator import (
            get_severity_label_cn,
        )

        parts = [
            f"项目供应链安全综合风险评分为 {report.overall_score}（{get_severity_label_cn(report.overall_score)}）"
        ]

        malicious = sum(
            1
            for f in report.all_findings
            if f.rule_id.startswith("malicious")
        )
        if malicious > 0:
            parts.append(f"检测到 {malicious} 个已知恶意依赖包")

        unpinned = sum(
            1
            for f in report.all_findings
            if f.rule_id == "version.unpinned"
        )
        if unpinned > 0:
            parts.append(f"{unpinned} 个组件版本未固定")

        source_issues = sum(
            1
            for f in report.all_findings if f.rule_id.startswith("source.")
        )
        if source_issues > 0:
            parts.append(f"{source_issues} 个组件来自不可信来源")

        return "；".join(parts) + "。"


def get_severity_label_cn(score: float) -> str:
    """获取等级中文名"""
    from opensca_scanner.core.scoring.calculator import SEVERITY_LEVELS

    for low, high, _, label_cn in SEVERITY_LEVELS:
        if low <= score < high:
            return label_cn
    return "无风险"
