package scan

import (
	"context"
	"strings"
)

// VersionRangeItem / VersionRangeResult 是 opensca-ai sidecar 版本区间抽取端点的元素契约
// （POST /api/internal/ai/version-ranges，对齐 Python VersionRangeExtractor + LLMExtractor）。
type VersionRangeItem struct {
	Description string `json:"description"`
}

type VersionRangeResult struct {
	AffectedVersion string `json:"affected_version"`
	Source          string `json:"source"`
	Error           string `json:"error,omitempty"`
}

// extractVersionRanges 调 opensca-ai sidecar 对缺少 affected_version 的漏洞做版本区间抽取，
// 返回回填后的漏洞列表。失败/降级只记 degradation，不中止扫描（与 Python 日志降级一致）。
func (st *scanState) extractVersionRanges(ctx context.Context, vulns []Vulnerability) []Vulnerability {
	cfg := st.cfg
	if cfg.VersionRangeScan == nil || len(vulns) == 0 {
		return vulns
	}
	var items []VersionRangeItem
	index := []int{}
	for i := range vulns {
		v := &vulns[i]
		if strings.TrimSpace(v.Description) != "" && strings.TrimSpace(v.AffectedVersion) == "" {
			items = append(items, VersionRangeItem{Description: v.Description})
			index = append(index, i)
		}
	}
	if len(items) == 0 {
		return vulns
	}
	results, skip, err := cfg.VersionRangeScan(ctx, items, cfg.EnableLLM, cfg.LLMAPIKey, cfg.LLMEndpoint)
	if err != nil {
		st.recordDegradation("version_range", "版本区间抽取失败，affected_version 可能缺失", err.Error(), "warning")
		return vulns
	}
	if skip != "" {
		st.recordDegradation("version_range", "版本区间抽取未执行", skip, "warning")
		return vulns
	}
	out := append([]Vulnerability{}, vulns...)
	firstErr := ""
	for j, result := range results {
		if j >= len(index) {
			break
		}
		if strings.TrimSpace(result.AffectedVersion) != "" {
			out[index[j]].AffectedVersion = result.AffectedVersion
		}
		if result.Error != "" && firstErr == "" {
			firstErr = result.Error
		}
	}
	if firstErr != "" {
		st.recordDegradation("version_range", "LLM 版本区间抽取存在失败（已保留正则结果）", firstErr, "warning")
	}
	return out
}

func aiComponentKey(name, version string) string {
	return strings.TrimSpace(name) + "\x00" + strings.TrimSpace(version)
}

// unavailableAIDetectorStatus 构造与 Python AIMaliciousRule._status_entry 同形的不可用状态，
// 使报告里「没查」与「没问题」可区分。
func unavailableAIDetectorStatus(modelPath string, threshold float64, reason string) map[string]any {
	return map[string]any{
		"rule_id":   "AI_MALICIOUS",
		"rule_name": "AI 恶意包检测",
		"kind":      "ai",
		"model":     modelPath,
		"threshold": threshold,
		"state":     "unavailable",
		"reason":    reason,
		"hits":      0,
		"samples":   []any{},
	}
}
