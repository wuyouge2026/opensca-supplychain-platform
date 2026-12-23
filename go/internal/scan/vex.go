package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// 本文件是 Python opensca_scanner/core/vex_consumer.py 的 Go 移植：
// 解析 CycloneDX-VEX / OpenVEX 文档并应用到平台发现（G-09）。
//
// 状态映射：
//   CycloneDX analysis.state: not_affected→false_positive, resolved/resolved_with_pedigree→closed,
//                             exploitable/in_triage→open, false_positive→false_positive, 其它→open
//   OpenVEX status:           not_affected→false_positive, fixed→closed, affected→open,
//                             under_investigation→open, 其它→open

// VEXEntry 是单条 VEX 声明（写入 finding.extra_data["vex"]）。
type VEXEntry struct {
	Status        string   `json:"status"`
	State         string   `json:"state"`
	Justification string   `json:"justification"`
	Detail        string   `json:"detail"`
	Products      []string `json:"products"`
	Format        string   `json:"format"`
}

// VEXIndex 是 CVE → VEX 声明的索引。
type VEXIndex map[string]VEXEntry

var openVEXMap = map[string]string{
	"not_affected":        "false_positive",
	"fixed":               "closed",
	"affected":            "open",
	"under_investigation": "open",
}

var cdxVEXMap = map[string]string{
	"not_affected":           "false_positive",
	"resolved":               "closed",
	"resolved_with_pedigree": "closed",
	"exploitable":            "open",
	"in_triage":              "open",
	"false_positive":         "false_positive",
}

// DetectVEXFormat 识别 VEX 文档格式：cyclonedx | openvex | unknown。
func DetectVEXFormat(doc map[string]any) string {
	if doc == nil {
		return "unknown"
	}
	bomFormat := strings.ToLower(getStr(doc, "bomFormat", ""))
	if bomFormat == "cyclonedx" {
		if _, ok := doc["vulnerabilities"]; ok {
			return "cyclonedx"
		}
	}
	if _, hasContext := doc["@context"]; hasContext {
		if _, hasStatements := doc["statements"]; hasStatements {
			return "openvex"
		}
	}
	return "unknown"
}

func stringSliceFromAny(list []any) []string {
	out := []string{}
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, getStr(m, "ref", ""))
		}
	}
	return out
}

// ParseCycloneDXVEX 解析 CycloneDX-VEX 文档。
func ParseCycloneDXVEX(doc map[string]any) VEXIndex {
	out := VEXIndex{}
	vulns, _ := doc["vulnerabilities"].([]any)
	for _, raw := range vulns {
		v, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(getStr(v, "id", "")))
		if cve == "" {
			continue
		}
		analysis, _ := v["analysis"].(map[string]any)
		state := strings.ToLower(strings.TrimSpace(getStr(analysis, "state", "")))
		products := []string{}
		if affects, ok := v["affects"].([]any); ok {
			products = stringSliceFromAny(affects)
		}
		status, ok := cdxVEXMap[state]
		if !ok {
			status = "open"
		}
		out[cve] = VEXEntry{
			Status:        status,
			State:         state,
			Justification: getStr(analysis, "justification", ""),
			Detail:        getStr(analysis, "detail", ""),
			Products:      products,
			Format:        "cyclonedx",
		}
	}
	return out
}

// ParseOpenVEX 解析 OpenVEX 文档。
func ParseOpenVEX(doc map[string]any) VEXIndex {
	out := VEXIndex{}
	statements, _ := doc["statements"].([]any)
	for _, raw := range statements {
		st, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		vuln, _ := st["vulnerability"].(map[string]any)
		cve := strings.ToUpper(strings.TrimSpace(getStr(vuln, "name", "")))
		if cve == "" {
			continue
		}
		statusRaw := strings.ToLower(strings.TrimSpace(getStr(st, "status", "")))
		products := []string{}
		if rawProducts, ok := st["products"].([]any); ok {
			for _, p := range rawProducts {
				if pm, ok := p.(map[string]any); ok {
					products = append(products, getStr(pm, "identifier", ""))
				}
			}
		}
		status, ok := openVEXMap[statusRaw]
		if !ok {
			status = "open"
		}
		out[cve] = VEXEntry{
			Status:        status,
			State:         statusRaw,
			Justification: getStr(st, "justification", ""),
			Detail:        getStr(st, "status_notes", ""),
			Products:      products,
			Format:        "openvex",
		}
	}
	return out
}

// LoadVEX 从文件路径或 JSON 字符串加载 VEX 并解析为索引。
func LoadVEX(source string) (VEXIndex, error) {
	trimmed := strings.TrimSpace(source)
	if trimmed == "" {
		return nil, fmt.Errorf("VEX 文档为空")
	}
	var raw []byte
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		data, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("VEX 文件不存在: %s", trimmed)
		}
		raw = data
	} else {
		raw = []byte(trimmed)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("VEX JSON 解析失败: %w", err)
	}
	switch DetectVEXFormat(doc) {
	case "cyclonedx":
		return ParseCycloneDXVEX(doc), nil
	case "openvex":
		return ParseOpenVEX(doc), nil
	default:
		return nil, fmt.Errorf("无法识别的 VEX 格式（期待 CycloneDX-VEX 或 OpenVEX）")
	}
}

// ApplyVEXToFindings 把 VEX 声明应用到发现（就地修改 status / extra_data["vex"]）。
// 返回 {"applied", "not_affected", "fixed"} 统计。
func ApplyVEXToFindings(findings []Finding, index VEXIndex) map[string]int {
	stats := map[string]int{"applied": 0, "not_affected": 0, "fixed": 0}
	if len(index) == 0 {
		return stats
	}
	for i := range findings {
		f := &findings[i]
		cve := ExtractCVE(f.ExtraData, f.RuleID)
		if cve == "" {
			continue
		}
		entry, ok := index[cve]
		if !ok {
			continue
		}
		if len(entry.Products) > 0 {
			compPurl := getStr(f.ExtraData, "purl", "")
			// products 明确限定了组件范围时，没有 purl 的 finding 不能默认命中；
			// 否则同一 CVE 在其它组件上的发现会被误豁免、从评分中排除。
			if compPurl == "" || !containsString(entry.Products, compPurl) {
				continue
			}
		}
		if f.ExtraData == nil {
			f.ExtraData = map[string]any{}
		}
		f.ExtraData["vex"] = entry
		stats["applied"]++
		if entry.Status == "open" {
			continue
		}
		f.Status = entry.Status
		switch entry.Status {
		case "false_positive":
			stats["not_affected"]++
		case "closed":
			stats["fixed"]++
		}
	}
	return stats
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
