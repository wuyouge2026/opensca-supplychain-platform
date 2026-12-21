package scan

import (
	_ "embed"
	"encoding/json"
	"strings"
)

// 本文件是 Python core/compliance/checker.py 的 Go 移植（等保 2.0 / 供应链专项 /
// 金融行业 / 基础评估 四种基线）。
//
// 基线数据：compliance_baselines.json 从 Python 包
// opensca_scanner/core/compliance/compliance_baselines.json 原样复制并 go:embed
// （Go 二进制独立运行，不依赖 Python 包目录）。Python 侧更新基线时须同步本文件（INV-7）。

//go:embed compliance_baselines.json
var complianceBaselinesJSON []byte

// DefaultComplianceBaselineID 是不传基线时的默认基线（与 Python DEFAULT_BASELINE_ID 一致）。
const DefaultComplianceBaselineID = "dengbao_general"

const mappingComplianceBaselineID = "dengbao_general"

var complianceSeverityLabels = map[string]string{
	"critical": "严重",
	"high":     "高危",
	"medium":   "中危",
	"low":      "低危",
}

var complianceSeverityValues = map[string]bool{
	"严重": true, "高危": true, "中危": true, "低危": true,
}

type complianceControl struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	EvaluationItems []string `json:"evaluation_items"`
	RelatedRules    []string `json:"related_rules"`
	Severity        string   `json:"severity"`
}

type complianceBaseline struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Controls    []complianceControl `json:"controls"`
}

var complianceBaselines = func() []complianceBaseline {
	var doc struct {
		Baselines []complianceBaseline `json:"baselines"`
	}
	if err := json.Unmarshal(complianceBaselinesJSON, &doc); err != nil {
		return nil
	}
	return doc.Baselines
}()

// complianceSeverityLabel 把英文严重度或已转换的中文标签统一成中文标签（对齐 _severity_label）。
func complianceSeverityLabel(value string) string {
	if label, ok := complianceSeverityLabels[value]; ok {
		return label
	}
	if complianceSeverityValues[value] {
		return value
	}
	return "中危"
}

// ComplianceBaselineIDs 返回可用基线 ID 列表（对应 list_baselines 的 id）。
func ComplianceBaselineIDs() []string {
	ids := make([]string, 0, len(complianceBaselines))
	for _, b := range complianceBaselines {
		ids = append(ids, b.ID)
	}
	return ids
}

func complianceControlsFor(baselineID string) []complianceControl {
	for _, b := range complianceBaselines {
		if b.ID == baselineID {
			return b.Controls
		}
	}
	return nil
}

// findingComplianceTags 对齐 checker.py::_finding_tags（rule_id 前缀 + source 归一）。
func findingComplianceTags(f Finding) map[string]bool {
	tags := map[string]bool{}
	rid := f.RuleID
	prefix := rid
	if idx := strings.Index(rid, "-"); idx >= 0 {
		prefix = rid[:idx]
	}
	tags[prefix] = true
	if strings.Contains(prefix, "_") {
		for _, part := range strings.Split(prefix, "_") {
			if part != "" {
				tags[part] = true
			}
		}
	}
	source := getStr(f.ExtraData, "source", "")
	if source != "" {
		up := strings.ToUpper(source)
		tags[strings.ReplaceAll(up, "-", "_")] = true
		tags[strings.ReplaceAll(up, "-", "")] = true
	}
	return tags
}

// CheckCompliance 根据 Findings 计算各合规控制项的评估结果（对齐 ComplianceChecker.check）。
// baselineID 为空时使用默认基线 dengbao_general；未知基线回退到 dengbao_general。
func CheckCompliance(allFindings []Finding, baselineID string) []map[string]any {
	if baselineID == "" {
		baselineID = DefaultComplianceBaselineID
	}
	controls := complianceControlsFor(baselineID)
	if len(controls) == 0 {
		// 未知基线回退到等保通用要求（对齐 Python load_mapping 兜底）
		controls = complianceControlsFor(mappingComplianceBaselineID)
		if len(controls) == 0 {
			return []map[string]any{}
		}
	}

	findingRules := map[string]bool{}
	findingTags := make([]map[string]bool, len(allFindings))
	for i, f := range allFindings {
		tags := findingComplianceTags(f)
		findingTags[i] = tags
		for tag := range tags {
			findingRules[tag] = true
		}
	}

	results := make([]map[string]any, 0, len(controls))
	for _, item := range controls {
		related := item.RelatedRules
		if related == nil {
			related = []string{}
		}
		matched := []string{}
		for _, r := range related {
			if findingRules[r] {
				matched = append(matched, r)
			}
		}
		relatedSet := map[string]bool{}
		for _, r := range related {
			relatedSet[r] = true
		}
		hasRelatedFinding := false
		hasCriticalFinding := false
		for i, f := range allFindings {
			intersects := false
			for tag := range findingTags[i] {
				if relatedSet[tag] {
					intersects = true
					break
				}
			}
			if !intersects {
				continue
			}
			hasRelatedFinding = true
			if f.Severity == "critical" || f.Severity == "high" {
				hasCriticalFinding = true
			}
		}
		status := "未覆盖"
		if hasCriticalFinding {
			status = "不符合"
		} else if len(matched) > 0 {
			if hasRelatedFinding {
				status = "部分符合"
			} else {
				status = "符合"
			}
		}
		evalItems := item.EvaluationItems
		if evalItems == nil {
			evalItems = []string{}
		}
		severityRaw := item.Severity
		if severityRaw == "" {
			severityRaw = "medium"
		}
		results = append(results, map[string]any{
			"id":               item.ID,
			"name":             item.Name,
			"description":      item.Description,
			"evaluation_items": evalItems,
			"matched_rules":    matched,
			"status":           status,
			"severity":         complianceSeverityLabel(severityRaw),
		})
	}
	return results
}
