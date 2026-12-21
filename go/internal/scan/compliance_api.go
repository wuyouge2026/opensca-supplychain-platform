package scan

import (
	"fmt"
	"strings"
)

// 本文件把合规基线的只读元数据/检查结果暴露给 HTTP 层（Phase 3d：legacy /compliance/* 迁入 Go）。
// 响应字段与 Python fastapi_app compliance 端点 / ComplianceControlItem 对齐。

var complianceBaselineAliases = map[string]string{
	"dbll":      "dbll_v2",
	"financial": "financial_2024",
}

// ResolveComplianceBaseline 解析基线 id（含历史别名）；空值取默认基线；未知值返回可读错误。
func ResolveComplianceBaseline(baseline string) (string, error) {
	baseline = strings.TrimSpace(baseline)
	if baseline == "" {
		return DefaultComplianceBaselineID, nil
	}
	resolved := baseline
	if alias, ok := complianceBaselineAliases[baseline]; ok {
		resolved = alias
	}
	for _, id := range ComplianceBaselineIDs() {
		if id == resolved {
			return resolved, nil
		}
	}
	ids := ComplianceBaselineIDs()
	available := "（无）"
	if len(ids) > 0 {
		available = strings.Join(ids, ", ")
	}
	return "", fmt.Errorf("未知的合规基线: %s；可用基线: %s", baseline, available)
}

// ComplianceBaselinesList 返回可选基线元信息列表（不含控制项）。
func ComplianceBaselinesList() []map[string]any {
	out := make([]map[string]any, 0, len(complianceBaselines))
	for _, b := range complianceBaselines {
		out = append(out, map[string]any{
			"id":          b.ID,
			"name":        b.Name,
			"description": b.Description,
		})
	}
	return out
}

// ComplianceControlsList 返回基线控制项定义（未检查状态：status=未覆盖）。
func ComplianceControlsList(baseline string) ([]map[string]any, error) {
	resolved, err := ResolveComplianceBaseline(baseline)
	if err != nil {
		return nil, err
	}
	controls := complianceControlsFor(resolved)
	out := make([]map[string]any, 0, len(controls))
	for _, item := range controls {
		items := item.EvaluationItems
		if items == nil {
			items = []string{}
		}
		severity := item.Severity
		if severity == "" {
			severity = "medium"
		}
		out = append(out, map[string]any{
			"id":               item.ID,
			"name":             item.Name,
			"description":      item.Description,
			"evaluation_items": items,
			"matched_rules":    []string{},
			"status":           "未覆盖",
			"severity":         complianceSeverityLabel(severity),
		})
	}
	return out, nil
}

// ComplianceCheckFindings 按基线对 Findings 执行合规检查，返回 ComplianceCheckResponse 形状。
func ComplianceCheckFindings(findings []Finding, baseline string) (map[string]any, error) {
	resolved, err := ResolveComplianceBaseline(baseline)
	if err != nil {
		return nil, err
	}
	controls := CheckCompliance(findings, resolved)
	compliant, partial, nonCompliant, uncovered := 0, 0, 0, 0
	for _, c := range controls {
		switch getStr(c, "status", "") {
		case "符合":
			compliant++
		case "部分符合":
			partial++
		case "不符合":
			nonCompliant++
		case "未覆盖":
			uncovered++
		}
	}
	overall := "未覆盖"
	if nonCompliant > 0 {
		overall = "不符合"
	} else if partial > 0 {
		overall = "部分符合"
	} else if compliant > 0 {
		overall = "符合"
	}
	return map[string]any{
		"controls":            controls,
		"compliant_count":     compliant,
		"partial_count":       partial,
		"non_compliant_count": nonCompliant,
		"uncovered_count":     uncovered,
		"total_count":         len(controls),
		"overall_status":      overall,
	}, nil
}
