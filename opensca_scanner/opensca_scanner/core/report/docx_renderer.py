"""Word 报告渲染器。

使用 docxtpl（python-docx + Jinja2）基于模板 docx 文件动态填充数据，
生成符合客户格式的 Word 报告。
"""

import logging
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _safe_filename(value: str, *, fallback: str = "report", max_length: int = 80) -> str:
    """把外部字符串（如被扫描项目名）收敛为安全的文件名片段。

    只保留字母/数字/汉字与 ``._-``，其余字符（含路径分隔符、控制字符）统一替换为下划线，
    并剔除以点/横线开头结尾的组合，避免路径穿越或隐藏文件；空值时回退到 fallback。

    Args:
        value: 原始字符串。
        fallback: 清洗后为空时使用的名称。
        max_length: 最大长度（避免超长文件名导致落盘失败）。

    Returns:
        安全的文件名片段（不含目录分隔符）。
    """
    raw = (value or "").strip()
    cleaned = re.sub(r"[^A-Za-z0-9\u4e00-\u9fff._-]+", "_", raw).strip("._-")
    if not cleaned:
        cleaned = fallback
    return cleaned[:max_length]


def _load_docx_template_class():
    """延迟导入 docxtpl 的 DocxTemplate。

    仅生成 Word 报告时才需要 docxtpl（及其 python-docx 依赖），
    顶层导入会让本模块在依赖缺失时直接 ImportError。

    Returns:
        docxtpl.DocxTemplate 类。

    Raises:
        RuntimeError: docxtpl 未安装。
    """
    try:
        from docxtpl import DocxTemplate
    except ImportError as exc:
        raise RuntimeError(
            "生成 Word 报告需要 docxtpl：pip install docxtpl"
        ) from exc
    return DocxTemplate


class DocxRenderer:
    """Word 报告渲染器。

    支持多种模板（默认/等保/金融），动态填充扫描结果数据。
    """

    def __init__(self, template_dir: str = ""):
        self.template_dir = template_dir or str(
            Path(__file__).parent.parent.parent / "templates" / "docx"
        )

    # ── 模板管理 ──────────────────────────────

    def list_templates(self) -> list[dict[str, str]]:
        """列出可用的 Word 模板。

        Returns:
            [{"id": "default", "name": "通用报告模板", "path": "..."}, ...]
        """
        tpl_dir = Path(self.template_dir)
        if not tpl_dir.exists():
            logger.warning(f"模板目录不存在: {tpl_dir}")
            return []

        templates = []
        mapping = {
            "default_template": {"id": "default", "name": "通用报告模板"},
            "dbll_template": {"id": "dbll", "name": "等保 2.0 评估模板"},
            "financial_template": {"id": "financial", "name": "金融行业评估模板"},
        }

        for f in sorted(tpl_dir.glob("*.docx")):
            key = f.stem
            if key in mapping:
                templates.append({**mapping[key], "path": str(f)})

        return templates

    # ── 报告生成 ──────────────────────────────

    def render(
        self,
        report: Any,
        template_id: str = "default",
        output_path: str = "",
        compliance_results: list[dict] | None = None,
    ) -> str:
        """生成 Word 报告。

        Args:
            report: Report 模型对象（scan_engine 输出）
            template_id: 模板 ID（default/dbll/financial）
            output_path: 输出文件路径，留空则自动生成
            compliance_results: 合规检查结果列表（可选）

        Returns:
            生成的 docx 文件路径
        """
        # 查找模板文件
        tpl_path = self._resolve_template(template_id)
        if not tpl_path:
            logger.error(f"模板不存在: {template_id}")
            raise FileNotFoundError(f"Word 模板未找到: {template_id}")

        # 自动生成输出路径
        if not output_path:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_name = _safe_filename(report.project_name)
            output_path = str(Path("./output") / f"{safe_name}_{ts}.docx")
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

        # 构建模板上下文
        context = self._build_context(report, template_id, compliance_results)

        # 渲染（docxtpl 延迟导入：顶层导入会让整个报告模块在缺依赖时无法加载）
        try:
            docx_template = _load_docx_template_class()
            doc = docx_template(tpl_path)
            doc.render(context)
            doc.save(output_path)
            logger.info(f"Word 报告已生成: {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"Word 报告生成失败: {e}")
            raise

    def _resolve_template(self, template_id: str) -> str | None:
        """根据 template_id 查找模板文件路径。"""
        tpl_dir = Path(self.template_dir)
        filename_map = {
            "default": "default_template.docx",
            "dbll": "dbll_template.docx",
            "financial": "financial_template.docx",
        }
        filename = filename_map.get(template_id)
        if not filename:
            return None
        path = tpl_dir / filename
        return str(path) if path.exists() else None

    def _build_context(
        self, report: Any, template_id: str, compliance_results: list[dict] | None
    ) -> dict[str, Any]:
        """构建模板渲染上下文。"""
        # 提取项目信息
        project_name = report.project_name or "未命名项目"
        component_count = report.total_components
        finding_count = len(report.all_findings) if hasattr(report, "all_findings") else 0

        # 风险分布
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in report.all_findings if hasattr(report, "all_findings") else []:
            sev = f.severity.lower() if hasattr(f, "severity") else "info"
            if sev in severity_counts:
                severity_counts[sev] += 1

        risk_distribution = (
            f"严重: {severity_counts['critical']} | "
            f"高危: {severity_counts['high']} | "
            f"中危: {severity_counts['medium']} | "
            f"低危: {severity_counts['low']} | "
            f"信息: {severity_counts['info']}"
        )

        # 高风险项
        high_items = [
            f for f in (report.all_findings if hasattr(report, "all_findings") else [])
            if hasattr(f, "severity") and f.severity.lower() in ("critical", "high")
        ][:10]
        high_risk_text = "\n".join(
            f"- [{f.severity}] {f.description[:100]}"
            for f in high_items
        ) if high_items else "未发现高风险项"

        # 组件清单
        components = []
        if hasattr(report, "enhanced_components"):
            for ec in report.enhanced_components:
                comp = ec.component if hasattr(ec, "component") else None
                if comp:
                    components.append({
                        "name": comp.name if hasattr(comp, "name") else "unknown",
                        "version": comp.version if hasattr(comp, "version") else "",
                        "license": (comp.license_spdx_id or comp.license_name or "") if hasattr(comp, "license_spdx_id") else "",
                    })
        components_text = "\n".join(
            f"{c['name']}@{c['version']} [{c['license']}]" if c["license"] else f"{c['name']}@{c['version']}"
            for c in components[:50]
        ) if components else "未检测到组件"

        # 漏洞详情
        vulns = []
        if hasattr(report, "all_findings"):
            for f in report.all_findings:
                if hasattr(f, "category") and f.category == "vulnerability":
                    vulns.append({
                        "id": f.rule_id,
                        "severity": f.severity,
                        "desc": (f.description or "")[:120],
                        "component": f"{f.component_name}@{f.component_version}" if f.component_name else "",
                    })
        vuln_text = "\n".join(
            f"[{v['severity']}] {v['id']}: {v['desc']} ({v['component']})"
            for v in vulns[:30]
        ) if vulns else "未发现漏洞"

        # 许可证合规
        licenses = set()
        for ec in getattr(report, "enhanced_components", []):
            comp = getattr(ec, "component", None)
            if comp:
                lic = getattr(comp, "license_spdx_id", "") or getattr(comp, "license_name", "")
                if lic:
                    licenses.add(lic)
        license_text = ", ".join(sorted(licenses)) if licenses else "未检测到许可证信息"

        # 合规检查
        compliance_text = ""
        if compliance_results:
            rows = []
            for item in compliance_results:
                status_mark = {"符合": "✅", "部分符合": "🟡", "不符合": "❌", "未覆盖": "⬜"}
                mark = status_mark.get(item.get("status", ""), "⬜")
                rows.append(f"{mark} [{item.get('severity', '')}] {item.get('name', '')} - {item.get('status', '')}")
            compliance_text = "\n".join(rows)

        # 修复建议
        remediation_text = ""
        if high_items:
            remediation_text = "建议优先修复以下高风险项：\n"
            for f in high_items[:5]:
                rec = getattr(f, "recommendation", "")
                remediation_text += f"\n1. {f.description[:80]}\n   {rec[:200] if rec else '请参考报告详情进行修复。'}"
        else:
            remediation_text = "未发现高风险项，当前项目供应链安全状态良好。"

        return {
            "meta_info": (
                f"报告生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                f"评估工具: OpenSCA Scanner\n"
                f"模板类型: {template_id}"
            ),
            "project_info": (
                f"项目名称: {project_name}\n"
                f"评估组件数: {component_count}\n"
                f"发现总数: {finding_count}\n"
                f"评估日期: {datetime.now().strftime('%Y-%m-%d')}"
            ),
            "scan_scope": (
                f"本次评估覆盖项目 {project_name} 的 "
                f"{component_count} 个组件依赖，"
                f"包括直接依赖和传递依赖的漏洞扫描、许可证合规检查和供应链风险评估。"
            ),
            "assessment_method": (
                "使用 OpenSCA Scanner 进行自动化供应链安全评估，包括：\n"
                "1. 依赖漏洞扫描（基于 NVD/OSV/CNNVD 漏洞库）\n"
                "2. 许可证合规性检查（SPDX 标准）\n"
                "3. 代码克隆/片段检测\n"
                "4. 二进制固件成分分析\n"
                "5. 可达性分析（可选）"
            ),
            "overall_score": f"{getattr(report, 'overall_score', 'N/A')}/100",
            "overall_level": getattr(report, "overall_level", "unknown"),
            "risk_distribution": risk_distribution,
            "high_risk_items": high_risk_text,
            "components_table": components_text,
            "vuln_details": vuln_text,
            "license_info": license_text,
            "compliance_check": compliance_text,
            "remediation": remediation_text,
            "appendix": "\n".join([
                "附录 A: 漏洞等级说明",
                "  严重(Critical): CVSS 9.0-10.0",
                "  高危(High): CVSS 7.0-8.9",
                "  中危(Medium): CVSS 4.0-6.9",
                "  低危(Low): CVSS 0.1-3.9",
                "",
                "附录 B: 参考标准",
                "  - NVD (National Vulnerability Database)",
                "  - OSV (Open Source Vulnerabilities)",
                "  - SPDX (Software Package Data Exchange)",
                "  - CycloneDX SBOM Standard",
                "",
                f"报告由 OpenSCA Scanner 自动生成于 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            ]),
        }