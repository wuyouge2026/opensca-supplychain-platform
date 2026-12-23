package scan

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

// 本文件是 Python opensca_scanner/core/scoring/calculator.py 的 Go 移植。
// 评分方向 0-100，越高越危险；公式、阈值、权重键名与 Python 完全一致。
//
// 未迁移：ThreatIntel（KEV/EPSS 外部情报加成）。Python 在缺省库时为 no-op；
// Go 侧同样不注水（extra_data 里已有的 known_exploited/epss_score 会被利用）。

// RiskBaseScores 是风险发现基础分值（对应 weights.yaml::risk_base_scores）。
var RiskBaseScores = map[string]float64{
	"malicious.confirmed":     95,
	"malicious.suspected":     80,
	"vulnerability.cvss_9_10": 85,
	"vulnerability.cvss_7_9":  70,
	"vulnerability.cvss_4_7":  50,
	"vulnerability.cvss_0_4":  25,
	"source.git":              48,
	"source.url":              48,
	"source.local":            38,
	"version.unpinned":        42,
	"version.prerelease":      18,
	"registry.unapproved":     68,
	"license.strong_copyleft": 70,
	"license.incompatible":    80,
	"license.unknown":         40,
	"component.deprecated":    35,
}

// SeverityBaseScores 是未匹配 rule_id 时按严重程度回退的基础分。
var SeverityBaseScores = map[string]float64{
	"critical": 85,
	"high":     65,
	"medium":   40,
	"low":      15,
	"info":     5,
}

type severityLevel struct {
	low, high float64
	label     string
	labelCN   string
}

var severityLevels = []severityLevel{
	{0, 15, "None", "无风险"},
	{15, 40, "Low", "低风险"},
	{40, 65, "Medium", "中风险"},
	{65, 85, "High", "高风险"},
	{85, 100.001, "Critical", "极危"},
}

// GetBaseScore 按 rule_id 取基础分，找不到返回 0。
func GetBaseScore(ruleID string) float64 { return RiskBaseScores[ruleID] }

// SeverityLabel 返回分数对应等级英文标签（None/Low/Medium/High/Critical）。
func SeverityLabel(score float64) string {
	for _, lv := range severityLevels {
		if score >= lv.low && score < lv.high {
			return lv.label
		}
	}
	return "None"
}

// SeverityLabelCN 返回分数对应等级中文标签。
func SeverityLabelCN(score float64) string {
	for _, lv := range severityLevels {
		if score >= lv.low && score < lv.high {
			return lv.labelCN
		}
	}
	return "无风险"
}

// RuleCategory 是 rule_id 到维度类别与中文名的映射（对齐 RULE_CATEGORY）。
var RuleCategory = map[string]struct{ Cat, NameCN string }{
	"malicious.confirmed":     {"malicious", "恶意依赖"},
	"malicious.suspected":     {"malicious", "恶意依赖"},
	"vulnerability.cvss_9_10": {"vulnerability", "漏洞风险"},
	"vulnerability.cvss_7_9":  {"vulnerability", "漏洞风险"},
	"vulnerability.cvss_4_7":  {"vulnerability", "漏洞风险"},
	"vulnerability.cvss_0_4":  {"vulnerability", "漏洞风险"},
	"source.git":              {"source_risk", "来源风险"},
	"source.url":              {"source_risk", "来源风险"},
	"source.local":            {"source_risk", "来源风险"},
	"version.unpinned":        {"version_policy", "版本风险"},
	"version.prerelease":      {"version_policy", "版本风险"},
	"registry.unapproved":     {"source_risk", "仓库风险"},
	"license.strong_copyleft": {"license", "许可证风险"},
	"license.incompatible":    {"license", "许可证风险"},
	"license.unknown":         {"license", "许可证风险"},
	"component.deprecated":    {"deprecated", "废弃组件"},
}

// LegacyRulePrefix 是旧规则前缀到维度类别的映射。
var LegacyRulePrefix = map[string]string{
	"MALICIOUS":      "malicious",
	"SOURCE_RISK":    "source_risk",
	"VERSION_POLICY": "version_policy",
	"LICENSE_CHECK":  "license",
	"CN_VULN":        "vulnerability",
	"VULN":           "vulnerability",
}

// ScoreCalculator 是评分计算器，可由 weights.yaml 覆盖权重。
// ThreatIntel 为 KEV/EPSS 情报（缺省从 OPENSCA_LIBPACK_ROOT 加载，库缺失时为 no-op）。
type ScoreCalculator struct {
	RiskBaseScores   map[string]float64
	ProjectWeights   map[string]float64
	ComponentWeights map[string]float64
	DimensionWeights map[string]float64
	ThreatIntel      *ThreatIntel
}

// NewScoreCalculator 创建默认权重计算器，weightsPath 非空且存在时加载覆盖。
func NewScoreCalculator(weightsPath string) *ScoreCalculator {
	c := &ScoreCalculator{
		RiskBaseScores:   copyFloatMap(RiskBaseScores),
		ProjectWeights:   map[string]float64{"max_component_weight": 0.65, "mean_share_divisor": 3.2},
		ComponentWeights: map[string]float64{"other_findings_weight": 0.35},
		ThreatIntel:      NewThreatIntel(""),
		DimensionWeights: map[string]float64{
			"vulnerability": 0.30, "malicious": 0.25, "license": 0.15,
			"source_risk": 0.10, "version_policy": 0.10, "deprecated": 0.05, "exploit": 0.05,
		},
	}
	if weightsPath != "" {
		_ = c.LoadWeights(weightsPath)
	}
	return c
}

func copyFloatMap(src map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// LoadWeights 从 weights.yaml 加载覆盖项。解析失败保留默认值并返回错误（不中断扫描）。
// 该解析器只处理 weights.yaml 的固定形态：两层缩进映射 + 标量值。
func (c *ScoreCalculator) LoadWeights(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	section := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimRight(line, " \t\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			key := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ":"))
			switch key {
			case "risk_base_scores", "project_score", "component_score", "dimension_weights":
				section = key
			default:
				section = ""
			}
			continue
		}
		if section == "" {
			continue
		}
		parts := strings.SplitN(strings.TrimSpace(line), ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		valStr := strings.TrimSpace(parts[1])
		val, err := strconv.ParseFloat(valStr, 64)
		if err != nil {
			continue
		}
		switch section {
		case "risk_base_scores":
			c.RiskBaseScores[key] = val
		case "project_score":
			c.ProjectWeights[key] = val
		case "component_score":
			c.ComponentWeights[key] = val
		case "dimension_weights":
			c.DimensionWeights[key] = val
		}
	}
	return scanner.Err()
}

// IsScored 判断发现是否参与评分（VEX 声明 false_positive/closed 的不计分）。
func IsScored(f Finding) bool {
	status := strings.ToLower(strings.TrimSpace(f.Status))
	return status != "false_positive" && status != "closed"
}

func toFloat(value any) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case int:
		return v != 0
	case int64:
		return v != 0
	default:
		return true
	}
}

// sourceContains 判断去重合并后的 source 串（如 depreach+osv-scanner）是否包含指定来源。
func sourceContains(source, want string) bool {
	for _, part := range strings.Split(source, "+") {
		if strings.TrimSpace(part) == want {
			return true
		}
	}
	return false
}

// ReachabilityFactor 返回可达性折扣因子（对齐 _get_reachability_factor）。
func ReachabilityFactor(f Finding) float64 {
	source, _ := f.ExtraData["source"].(string)
	if sourceContains(source, "depreach") {
		reach, ok := f.ExtraData["reachability"].(map[string]any)
		if !ok || len(reach) == 0 {
			return 0.7
		}
		for _, info := range reach {
			if m, ok := info.(map[string]any); ok && truthy(m["is_reachable"]) {
				return 1.0
			}
		}
		return 0.3
	}
	if sourceContains(source, "osv-scanner") {
		switch v := f.ExtraData["is_called"].(type) {
		case bool:
			if v {
				return 1.0
			}
			return 0.3
		default:
			return 0.7
		}
	}
	if sourceContains(source, "trivy") || sourceContains(source, "semgrep") || sourceContains(source, "jelly") {
		return 0.7
	}
	return 1.0
}

// FindingScore 计算单个发现的基础分（对齐 _get_finding_score，不含外部 KEV/EPSS 情报）。
func (c *ScoreCalculator) FindingScore(f Finding) float64 {
	base := c.RiskBaseScores[f.RuleID]
	if raw, ok := f.ExtraData["base_score"]; ok {
		if v, ok := toFloat(raw); ok {
			base = v
		}
	}
	if base == 0 {
		base = SeverityBaseScores[f.Severity]
	}
	source, _ := f.ExtraData["source"].(string)
	isVuln := f.Category == "vulnerability" || sourceContains(source, "depreach") || sourceContains(source, "osv-scanner") || sourceContains(source, "trivy")
	if isVuln {
		base *= ReachabilityFactor(f)
		// G-04：KEV/EPSS 修复优先级——在可达性折扣之后应用。
		// 标注写入 finding.extra_data（map 为引用类型，随报告输出）。
		if c.ThreatIntel != nil {
			if cve := ExtractCVE(f.ExtraData, f.RuleID); cve != "" {
				boosted, tags := c.ThreatIntel.ApplyPriority(base, cve)
				base = boosted
				if len(tags) > 0 && f.ExtraData != nil {
					for k, v := range tags {
						f.ExtraData[k] = v
					}
				}
			}
		}
	}
	return base
}

// ComponentScore 计算单个组件风险分：MIN(100, 最高分 + Σ其他 × 0.35)。
func (c *ScoreCalculator) ComponentScore(findings []Finding) float64 {
	if len(findings) == 0 {
		return 0
	}
	scores := make([]float64, 0, len(findings))
	for _, f := range findings {
		if !IsScored(f) {
			continue
		}
		scores = append(scores, c.FindingScore(f))
	}
	if len(scores) == 0 {
		return 0
	}
	sort.Slice(scores, func(i, j int) bool { return scores[i] > scores[j] })
	highest := scores[0]
	others := 0.0
	for _, s := range scores[1:] {
		others += s
	}
	marginal, ok := c.ComponentWeights["other_findings_weight"]
	if !ok {
		marginal = 0.35
	}
	score := highest + others*marginal
	return roundHalfEven(math.Min(100.0, score), 2)
}

// ProjectScore 计算项目综合分：MIN(100, 最大组件分 × 0.65 + Σ组件分 / (n × 3.2))。
func (c *ScoreCalculator) ProjectScore(components []EnhancedComponent) (float64, string) {
	if len(components) == 0 {
		return 0, "None"
	}
	maxScore := math.Inf(-1)
	sum := 0.0
	for _, comp := range components {
		if comp.RiskScore > maxScore {
			maxScore = comp.RiskScore
		}
		sum += comp.RiskScore
	}
	maxWeight, ok := c.ProjectWeights["max_component_weight"]
	if !ok {
		maxWeight = 0.65
	}
	divisor, ok := c.ProjectWeights["mean_share_divisor"]
	if !ok {
		divisor = 3.2
	}
	if divisor <= 0 {
		divisor = 3.2
	}
	n := float64(len(components))
	score := roundHalfEven(math.Min(100.0, maxScore*maxWeight+sum/(n*divisor)), 2)
	return score, SeverityLabel(score)
}

// FindingCategory 返回发现归属的评分维度（对齐 _get_finding_category）。
func FindingCategory(f Finding) string {
	if entry, ok := RuleCategory[f.RuleID]; ok {
		return entry.Cat
	}
	prefix := ""
	if idx := strings.Index(f.RuleID, "_"); idx >= 0 {
		prefix = f.RuleID[:idx]
	}
	if cat, ok := LegacyRulePrefix[prefix]; ok {
		return cat
	}
	switch f.Category {
	case "malicious", "vulnerability", "source_risk", "version_policy", "license", "deprecated":
		return f.Category
	}
	return "vulnerability"
}

// ExploitPriorityScore 计算漏洞发现的利用优先级分（KEV > EPSS > 严重程度回退）。
func ExploitPriorityScore(f Finding) float64 {
	if truthy(f.ExtraData["known_exploited"]) {
		return 95
	}
	if epss, ok := toFloat(f.ExtraData["epss_score"]); ok {
		switch {
		case epss >= 0.5:
			return 85
		case epss >= 0.1:
			return 65
		case epss > 0:
			return 50
		default:
			return 30
		}
	}
	switch strings.ToLower(f.Severity) {
	case "critical":
		return 80
	case "high":
		return 65
	case "medium":
		return 45
	case "low":
		return 25
	case "info":
		return 10
	default:
		return 40
	}
}

// DimensionScoreMap 计算七维风险分（对齐 calculate_dimension_scores）。
func (c *ScoreCalculator) DimensionScoreMap(all []Finding) map[string]float64 {
	dims := map[string]float64{
		"malicious": 0, "vulnerability": 0, "source_risk": 0,
		"version_policy": 0, "license": 0, "deprecated": 0, "exploit": 0,
	}
	grouped := map[string][]Finding{
		"malicious": {}, "vulnerability": {}, "source_risk": {},
		"version_policy": {}, "license": {}, "deprecated": {},
	}
	active := make([]Finding, 0, len(all))
	for _, f := range all {
		if IsScored(f) {
			active = append(active, f)
		}
	}
	for _, f := range active {
		cat := FindingCategory(f)
		if _, ok := grouped[cat]; ok {
			grouped[cat] = append(grouped[cat], f)
		}
	}
	for cat, list := range grouped {
		if len(list) == 0 {
			dims[cat] = 0
			continue
		}
		total := 0.0
		for _, f := range list {
			total += c.FindingScore(f)
		}
		dims[cat] = roundHalfEven(total/float64(len(list)), 2)
	}
	exploitScores := make([]float64, 0)
	for _, f := range active {
		if FindingCategory(f) == "vulnerability" {
			exploitScores = append(exploitScores, ExploitPriorityScore(f))
		}
	}
	if len(exploitScores) > 0 {
		total := 0.0
		for _, s := range exploitScores {
			total += s
		}
		dims["exploit"] = roundHalfEven(total/float64(len(exploitScores)), 2)
	}
	return dims
}

// DimensionScores 计算报告使用的 DimensionScores 结构。
func (c *ScoreCalculator) DimensionScores(all []Finding) DimensionScores {
	d := c.DimensionScoreMap(all)
	return DimensionScores{
		MaliciousRisk:        d["malicious"],
		VulnerabilityDensity: d["vulnerability"],
		SourceRisk:           d["source_risk"],
		VersionPolicy:        d["version_policy"],
		LicenseRisk:          d["license"],
		Deprecated:           d["deprecated"],
		ExploitDifficulty:    d["exploit"],
	}
}

// roundHalfEven 模拟 Python round(x, digits)：对二进制精确值做银行家舍入。
// 不做 epsilon 修正——Python 的 round(2.675, 2) 就是 2.67（二进制值略小于中点），
// 加 epsilon 反而会与 Python 结果不一致。
func roundHalfEven(value float64, digits int) float64 {
	pow := math.Pow(10, float64(digits))
	return math.RoundToEven(value*pow) / pow
}
