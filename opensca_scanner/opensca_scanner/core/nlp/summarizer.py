"""智能风险评估摘要生成器。

基于 BART-base-chinese 微调的摘要生成模块，
对每个 risk finding 生成一句话摘要。
也支持规则模板降级（无模型时）。
"""

import logging
from typing import Any

logger = logging.getLogger(__name__)


class RiskSummarizer:
    """风险摘要生成器。

    对 Finding 对象生成一句话摘要。
    支持 BART 模型生成（需微调）和规则模板降级。

    Attributes:
        model_path: BART 模型路径（可选，用于模型摘要）
    """

    def __init__(self, model_path: str = ""):
        self.model_path = model_path
        self._model = None
        self._tokenizer = None

    def summarize(self, finding) -> str:
        """为单个 Finding 生成摘要。

        Args:
            finding: Finding 对象（需包含 severity, component_name, description, category 等属性）

        Returns:
            一句话摘要（≤ 50 字）
        """
        # 如果有微调模型
        if self.is_model_ready():
            try:
                return self._model_summarize(finding)
            except Exception as e:
                logger.warning(f"模型摘要失败，降级到模板: {e}")

        # 规则模板降级
        return self._template_summarize(finding)

    def _template_summarize(self, finding) -> str:
        """使用规则模板生成摘要。"""
        severity_map = {
            "critical": "严重", "high": "高危", "medium": "中危",
            "low": "低危", "info": "提示",
        }
        sev = severity_map.get(finding.severity, finding.severity)
        comp = finding.component_name or "未知组件"
        desc = (finding.description or "")[:50]

        if finding.category == "vulnerability":
            return f"{comp} 存在{sev}漏洞：{desc}"
        elif finding.category == "malicious":
            return f"检测到{sev}恶意包：{comp}"
        elif finding.category == "license":
            return f"{comp} 许可证合规问题：{desc}"
        elif finding.category == "code_quality":
            return f"{comp} 代码质量问题：{desc}"
        else:
            return f"{comp}：{desc}"

    def _model_summarize(self, finding) -> str:
        """使用 BART 模型生成摘要。"""
        # 加载模型（懒加载）
        if self._model is None:
            from transformers import AutoModelForSeq2SeqLM, AutoTokenizer
            self._tokenizer = AutoTokenizer.from_pretrained(self.model_path)
            self._model = AutoModelForSeq2SeqLM.from_pretrained(self.model_path)

        input_text = (
            f"风险类型：{finding.category}，严重程度：{finding.severity}，"
            f"组件：{finding.component_name}，描述：{finding.description[:200]}"
        )
        inputs = self._tokenizer(input_text, return_tensors="pt", truncation=True, max_length=256)
        outputs = self._model.generate(**inputs, max_length=50, num_beams=2)
        summary = self._tokenizer.decode(outputs[0], skip_special_tokens=True)
        return summary

    def is_model_ready(self) -> bool:
        """检查 BART 模型是否可用。"""
        if not self.model_path:
            return False
        import os
        config_path = os.path.join(self.model_path, "config.json")
        return os.path.isfile(config_path)

    def summarize_batch(self, findings: list) -> list[str]:
        """批量生成摘要。"""
        return [self.summarize(f) for f in findings]

    # ─────────────────────────────────────────────
    # 以下为 Task 2.4 — 报告自动解读 / 执行摘要
    # ─────────────────────────────────────────────

    def generate_executive_summary(
        self,
        report,
        top_n: int = 3,
        use_llm: bool = False,
        llm_extractor=None,
    ) -> dict[str, Any]:
        """生成报告执行摘要。

        Args:
            report: Report 对象
            top_n: TOP N 风险点数量
            use_llm: 是否使用 LLM 生成
            llm_extractor: LLMExtractor 实例（用于 LLM 模式）

        Returns:
            {
                "summary": str,       # 执行摘要文本
                "top_risks": [...],    # TOP N 风险点
                "recommendations": [...] # 修复建议
            }
        """
        # 按 severity + reachability 排序找出 TOP 风险
        scored_findings = []
        for f in report.all_findings:
            base_score = f.extra_data.get("base_score", 0)
            source = f.extra_data.get("source", "")
            is_reachable = self._check_reachability_from_extra(f)

            # 可达漏洞加权
            if is_reachable:
                base_score = min(100, base_score * 1.2)

            scored_findings.append((base_score, f, is_reachable))

        scored_findings.sort(key=lambda x: x[0], reverse=True)
        top_risks = scored_findings[:top_n]

        # 生成摘要文本
        if use_llm and llm_extractor and getattr(llm_extractor, "api_key", ""):
            summary = self._llm_summary(report, top_risks, llm_extractor)
        else:
            summary = self._template_executive_summary(report, top_risks)

        # 建议
        recommendations = []
        for score, finding, reachable in top_risks:
            if finding.recommendation:
                recommendations.append({
                    "priority": "P0" if score >= 85 else "P1",
                    "component": f"{finding.component_name}@{finding.component_version}",
                    "issue": finding.description[:100],
                    "suggestion": finding.recommendation,
                    "reachable": reachable,
                })

        return {
            "summary": summary,
            "top_risks": [
                {
                    "id": f.rule_id,
                    "component": f"{f.component_name}@{f.component_version}",
                    "severity": f.severity,
                    "score": score,
                    "reachable": reachable,
                }
                for score, f, reachable in top_risks
            ],
            "recommendations": recommendations,
        }

    def _template_executive_summary(self, report, top_risks) -> str:
        """规则模板生成执行摘要。"""
        from opensca_scanner.core.scoring.calculator import get_severity_label_cn

        total = report.total_components
        findings_count = len(report.all_findings)
        score = report.overall_score
        level = get_severity_label_cn(score)

        parts = [
            f"本次扫描评估了 {total} 个组件，发现 {findings_count} 个风险项。",
            f"综合风险评分 {score:.1f}/100（{level}）。",
        ]

        reachable = sum(1 for _, f, r in top_risks if r)
        if reachable > 0:
            parts.append(f"其中 {reachable} 个为可达漏洞，建议优先修复。")

        parts.append("建议按 P0→P1→P2 优先级顺序处理修复事项。")

        return " ".join(parts)

    def _llm_summary(self, report, top_risks, llm_extractor) -> str:
        """LLM 生成执行摘要。"""
        prompt = self._build_summary_prompt(report, top_risks)
        result = llm_extractor._call_llm(prompt)
        if result and "summary" in result:
            return result["summary"]
        return self._template_executive_summary(report, top_risks)

    def _build_summary_prompt(self, report, top_risks) -> str:
        """构建 LLM 摘要 prompt。"""
        risks_text = "\n".join([
            f"- [{sev}] {f.component_name}@{f.component_version}: {f.description[:100]}"
            for _, f, sev in [(s, f, f.severity) for s, f, _ in top_risks]
        ])
        return (
            f"请为以下供应链安全评估报告生成执行摘要（200字以内）：\n"
            f"项目评分：{report.overall_score}/100\n"
            f"组件数：{report.total_components}\n"
            f"风险数：{len(report.all_findings)}\n"
            f"TOP风险：\n{risks_text}\n"
            "请提供：1) 总体评价 2) 主要风险 3) 整改建议\n"
            "返回 JSON 格式：{\"summary\": \"...\"}"
        )

    @staticmethod
    def _check_reachability_from_extra(finding) -> bool | None:
        """从 extra_data 提取可达性状态。"""
        source = finding.extra_data.get("source", "")
        if source == "depreach":
            reach = finding.extra_data.get("reachability", {})
            if isinstance(reach, dict):
                for info in reach.values():
                    if isinstance(info, dict) and info.get("is_reachable"):
                        return True
                return False if reach else None
        elif source == "osv-scanner":
            return finding.extra_data.get("is_called", None)
        return None
