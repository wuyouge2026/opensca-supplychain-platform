package scan

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// 本文件是 Python core/nlp/summarizer.py 的 Go 移植（执行摘要 / 模板路径）。
// Python ScanEngine 调用 RiskSummarizer()（不加载模型）→ generate_executive_summary(report)
// 默认 use_llm=False → 始终走模板分支；Go 侧只实现模板路径（模型摘要/LLM 属 opensca-ai）。

// SummaryPromptVersion 是执行摘要提示词/结构版本（与 Python SUMMARY_PROMPT_VERSION 对齐）。
const SummaryPromptVersion = "v2"

// checkReachabilityFromExtra 从 extra_data 提取可达性状态（对齐 _check_reachability_from_extra）。
// 返回 nil 表示无结论。
func checkReachabilityFromExtra(f Finding) *bool {
	source := getStr(f.ExtraData, "source", "")
	if sourceContains(source, "depreach") {
		reach, ok := f.ExtraData["reachability"].(map[string]any)
		if ok {
			for _, info := range reach {
				if m, ok := info.(map[string]any); ok && truthy(m["is_reachable"]) {
					t := true
					return &t
				}
			}
			if len(reach) > 0 {
				falseVal := false
				return &falseVal
			}
		}
		return nil
	}
	if sourceContains(source, "osv-scanner") {
		if v, ok := f.ExtraData["is_called"].(bool); ok {
			b := v
			return &b
		}
		return nil
	}
	return nil
}

func reachableOutputValue(reachable *bool) any {
	if reachable == nil {
		return nil
	}
	return *reachable
}

// SummarizeFinding 为单个发现生成一句话模板摘要（对齐 _template_summarize）。
func SummarizeFinding(f Finding) string {
	severityMap := map[string]string{
		"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示",
	}
	sev, ok := severityMap[f.Severity]
	if !ok {
		sev = f.Severity
	}
	comp := f.ComponentName
	if comp == "" {
		comp = "未知组件"
	}
	desc := truncateRunes(f.Description, 50)
	switch f.Category {
	case "vulnerability":
		return fmt.Sprintf("%s 存在%s漏洞：%s", comp, sev, desc)
	case "malicious":
		return fmt.Sprintf("检测到%s恶意包：%s", sev, comp)
	case "license":
		return fmt.Sprintf("%s 许可证合规问题：%s", comp, desc)
	case "code_quality":
		return fmt.Sprintf("%s 代码质量问题：%s", comp, desc)
	default:
		return fmt.Sprintf("%s：%s", comp, desc)
	}
}

type scoredFinding struct {
	score     float64
	finding   Finding
	reachable *bool
}

// GenerateExecutiveSummary 生成报告执行摘要（对齐 generate_executive_summary 的模板路径）。
// 返回 {"summary","promptVersion","summarySource","top_risks","recommendations"}。
func GenerateExecutiveSummary(report *Report, topN int) map[string]any {
	if topN <= 0 {
		topN = 3
	}
	scored := make([]scoredFinding, 0, len(report.AllFindings))
	for _, f := range report.AllFindings {
		baseScore := 0.0
		if raw, ok := f.ExtraData["base_score"]; ok {
			if v, ok := toFloat(raw); ok {
				baseScore = v
			}
		}
		reachable := checkReachabilityFromExtra(f)
		if reachable != nil && *reachable {
			baseScore = math.Min(100, baseScore*1.2)
		}
		scored = append(scored, scoredFinding{score: baseScore, finding: f, reachable: reachable})
	}
	sort.SliceStable(scored, func(i, j int) bool { return scored[i].score > scored[j].score })
	if len(scored) > topN {
		scored = scored[:topN]
	}

	summary := templateExecutiveSummary(report, scored)

	topRisks := make([]map[string]any, 0, len(scored))
	recommendations := make([]map[string]any, 0, len(scored))
	for _, item := range scored {
		f := item.finding
		component := f.ComponentName + "@" + f.ComponentVersion
		reachableVal := reachableOutputValue(item.reachable)
		topRisks = append(topRisks, map[string]any{
			"id":        f.RuleID,
			"component": component,
			"severity":  f.Severity,
			"score":     item.score,
			"reachable": reachableVal,
		})
		if f.Recommendation != "" {
			priority := "P1"
			if item.score >= 85 {
				priority = "P0"
			}
			recommendations = append(recommendations, map[string]any{
				"priority":   priority,
				"component":  component,
				"issue":      truncateRunes(f.Description, 100),
				"suggestion": f.Recommendation,
				"reachable":  reachableVal,
			})
		}
	}
	return map[string]any{
		"summary":         summary,
		"promptVersion":   SummaryPromptVersion,
		"summarySource":   "template",
		"top_risks":       topRisks,
		"recommendations": recommendations,
	}
}

func templateExecutiveSummary(report *Report, top []scoredFinding) string {
	parts := []string{
		fmt.Sprintf("本次扫描评估了 %d 个组件，发现 %d 个风险项。", report.TotalComponents, len(report.AllFindings)),
		fmt.Sprintf("综合风险评分 %.1f/100（%s）。", report.OverallScore, SeverityLabelCN(report.OverallScore)),
	}
	reachable := 0
	for _, item := range top {
		if item.reachable != nil && *item.reachable {
			reachable++
		}
	}
	if reachable > 0 {
		parts = append(parts, fmt.Sprintf("其中 %d 个为可达漏洞，建议优先修复。", reachable))
	}
	parts = append(parts, "建议按 P0→P1→P2 优先级顺序处理修复事项。")
	return strings.Join(parts, " ")
}
