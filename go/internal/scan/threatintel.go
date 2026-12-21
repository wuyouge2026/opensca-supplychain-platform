package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// 本文件是 Python opensca_scanner/core/scoring/threat_intel.py 的 Go 移植：
// 从 libpack 的 platform/kev.json 与 platform/epss-top.json 读取 KEV/EPSS 情报，
// 对 vulnerability 类发现做确定性加价与标注（缺失库时为 no-op，不注水）。
//
// 规则：KEV 命中 → base = max(base, 92) 且标注 kev=true；
//       EPSS ≥ 0.5 → +10；≥ 0.1 → +5；≥ 0.02 → +2；上限 100；
//       标注 epss / epss_percentile / epss_boost。

const (
	kevMinBase = 92.0
)

var epssBoosts = []struct {
	threshold float64
	boost     float64
}{
	{0.5, 10.0},
	{0.1, 5.0},
	{0.02, 2.0},
}

// ThreatIntel 持有 KEV 集合与 EPSS 分数表。
type ThreatIntel struct {
	kev  map[string]bool
	epss map[string][2]float64 // cve -> (epss, percentile)
}

// NewThreatIntel 从 libpackRoot（缺省取环境变量 OPENSCA_LIBPACK_ROOT）加载情报。
// 库缺失/解析失败时退化为空表（no-op），与 Python 一致。
func NewThreatIntel(libpackRoot string) *ThreatIntel {
	ti := &ThreatIntel{kev: map[string]bool{}, epss: map[string][2]float64{}}
	root := strings.TrimSpace(libpackRoot)
	if root == "" {
		root = strings.TrimSpace(os.Getenv("OPENSCA_LIBPACK_ROOT"))
	}
	if root == "" {
		return ti
	}
	ti.loadKEV(filepath.Join(root, "platform", "kev.json"))
	ti.loadEPSS(filepath.Join(root, "platform", "epss-top.json"))
	return ti
}

func (ti *ThreatIntel) loadKEV(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Cves []struct {
			Cve string `json:"cve"`
		} `json:"cves"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return
	}
	for _, entry := range doc.Cves {
		if cve := strings.ToUpper(strings.TrimSpace(entry.Cve)); cve != "" {
			ti.kev[cve] = true
		}
	}
}

func (ti *ThreatIntel) loadEPSS(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Scores []struct {
			Cve        string  `json:"cve"`
			Epss       float64 `json:"epss"`
			Percentile float64 `json:"percentile"`
		} `json:"scores"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return
	}
	for _, row := range doc.Scores {
		if cve := strings.ToUpper(strings.TrimSpace(row.Cve)); cve != "" {
			ti.epss[cve] = [2]float64{row.Epss, row.Percentile}
		}
	}
}

// IsKEV 判断 CVE 是否在 KEV 集合中。
func (ti *ThreatIntel) IsKEV(cve string) bool {
	if ti == nil {
		return false
	}
	key := strings.ToUpper(strings.TrimSpace(cve))
	return key != "" && ti.kev[key]
}

// EPSS 返回 (epss, percentile, ok)。
func (ti *ThreatIntel) EPSS(cve string) (float64, float64, bool) {
	if ti == nil {
		return 0, 0, false
	}
	key := strings.ToUpper(strings.TrimSpace(cve))
	if key == "" {
		return 0, 0, false
	}
	pair, ok := ti.epss[key]
	if !ok {
		return 0, 0, false
	}
	return pair[0], pair[1], true
}

// ApplyPriority 对单个漏洞发现的基础分应用 KEV/EPSS 优先级。
// 返回 (调整后的分数, 追加到 extra_data 的标注)。
func (ti *ThreatIntel) ApplyPriority(base float64, cve string) (float64, map[string]any) {
	tags := map[string]any{}
	score := base
	if ti.IsKEV(cve) {
		if kevMinBase > score {
			score = kevMinBase
		}
		tags["kev"] = true
	}
	if epss, percentile, ok := ti.EPSS(cve); ok {
		tags["epss"] = roundHalfEven(epss, 5)
		if percentile != 0 {
			tags["epss_percentile"] = roundHalfEven(percentile, 5)
		}
		for _, b := range epssBoosts {
			if epss >= b.threshold {
				score += b.boost
				if score > 100.0 {
					score = 100.0
				}
				tags["epss_boost"] = b.boost
				break
			}
		}
	}
	if score > 100.0 {
		score = 100.0
	}
	return score, tags
}

// ExtractCVE 从 finding 提取 CVE 编号（对齐 ThreatIntel.extract_cve）：
// 优先 extra_data 的 cve_id/cve/vulnerability_id（字符串且以 CVE- 开头），其次 rule_id。
func ExtractCVE(extraData map[string]any, ruleID string) string {
	for _, key := range []string{"cve_id", "cve", "vulnerability_id"} {
		val, ok := extraData[key].(string)
		if !ok {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(val))
		if strings.HasPrefix(upper, "CVE-") {
			return upper
		}
	}
	rid := strings.ToUpper(strings.TrimSpace(ruleID))
	if strings.HasPrefix(rid, "CVE-") {
		return rid
	}
	return ""
}
