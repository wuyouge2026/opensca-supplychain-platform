// Package scan 是 Go 版扫描核心（Phase 2）：引擎编排、发现归一化/去重、
// 规则、评分与报告渲染。
//
// 行为契约与 Python 版 opensca_scanner 对齐：
//   - cli/scan_engine.py          扫描编排与报告构建
//   - core/aggregator/result_merger.py  外部引擎结果 → Finding、去重
//   - core/scoring/calculator.py  评分公式
//   - core/report/json_renderer.py      报告 JSON schema
//   - core/engine_stages/**       引擎阶段与 engine_coverage 摘要
//
// 未迁移的部分（在 README 中登记）：AI/NLP 规则、DepReach 原生模块（走 sidecar）、
// 合规检查/执行摘要/许可证在线解析、CN 漏洞库 SQLite（Phase 2 先用 JSON 兜底）。
package scan

// Component 是解析得到的依赖组件（对应 Python core.models.Component）。
type Component struct {
	Name          string         `json:"name"`
	Vendor        string         `json:"vendor"`
	Version       string         `json:"version"`
	Language      string         `json:"language"`
	Paths         []string       `json:"paths"`
	Purl          string         `json:"purl"`
	LicenseName   string         `json:"license_name"`
	LicenseSpdxID string         `json:"license_spdx_id"`
	RawMetadata   map[string]any `json:"raw_metadata,omitempty"`
}

// Vulnerability 是 OpenSCA/国内库匹配得到的漏洞条目（对应 Python Vulnerability）。
type Vulnerability struct {
	ID              string `json:"id"`
	CveID           string `json:"cve_id"`
	CnnvdID         string `json:"cnnvd_id"`
	CnvdID          string `json:"cnvd_id"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Suggestion      string `json:"suggestion"`
	AttackType      string `json:"attack_type"`
	ReleaseDate     string `json:"release_date"`
	SecurityLevelID int    `json:"security_level_id"`
	ExploitLevelID  int    `json:"exploit_level_id"`
	Source          string `json:"source"`
	ComponentName   string `json:"component_name"`
	AffectedVersion string `json:"affected_version"`
}

// Finding 是规则/引擎产出的单条发现（对应 Python Finding）。
type Finding struct {
	RuleID           string         `json:"rule_id"`
	RuleName         string         `json:"rule_name"`
	Category         string         `json:"category"`
	Severity         string         `json:"severity"`
	Description      string         `json:"description"`
	Recommendation   string         `json:"recommendation"`
	ExtraData        map[string]any `json:"extra_data"`
	ComponentName    string         `json:"component_name"`
	ComponentVersion string         `json:"component_version"`
	Status           string         `json:"status"`
}

// NewFinding 创建带默认 status=open、非空 extra_data 的 Finding，
// 与 Python pydantic 模型默认值一致（序列化输出不出现 null）。
func NewFinding() Finding {
	return Finding{ExtraData: map[string]any{}, Status: "open"}
}

// OpenSCAResult 是 OpenSCA CLI / 依赖文档解析后的中间结果。
type OpenSCAResult struct {
	ToolName        string
	ToolVersion     string
	Components      []Component
	Vulnerabilities []Vulnerability
	RawJSON         map[string]any
}

// EnhancedComponent 是带风险评分与归属发现的组件。
type EnhancedComponent struct {
	Component              Component
	MatchedVulnerabilities []Vulnerability
	Findings               []Finding
	RiskScore              float64
	RiskLevel              string
	SuggestedFix           map[string]any
}

// DimensionScores 是七维风险分（对应 Python DimensionScores）。
type DimensionScores struct {
	VulnerabilityDensity float64 `json:"vulnerability_density"`
	ExploitDifficulty    float64 `json:"exploit_difficulty"`
	LicenseRisk          float64 `json:"license_risk"`
	SourceRisk           float64 `json:"source_risk"`
	VersionPolicy        float64 `json:"version_policy"`
	MaliciousRisk        float64 `json:"malicious_risk"`
	Deprecated           float64 `json:"deprecated"`
}

// StageSummary 是 engine_coverage 的单项（与 Python run_stages 产出一致）。
type StageSummary struct {
	Stage    string `json:"stage"`
	Ran      bool   `json:"ran"`
	Degraded bool   `json:"degraded,omitempty"`
	Findings int    `json:"findings"`
	Error    string `json:"error"`
	Note     string `json:"note,omitempty"`
}

// Report 是一次扫描的完整结果。
type Report struct {
	ProjectName          string
	ScanTime             string
	EngineVersion        string
	TotalComponents      int
	VulnerableComponents int
	OverallScore         float64
	OverallLevel         string
	DimensionScores      DimensionScores
	EnhancedComponents   []EnhancedComponent
	AllFindings          []Finding
	SBOMEntries          []SBOMEntry
	ToolName             string
	ToolVersion          string
	ExecutiveSummary     any
	ComplianceResults    any
	DetectorStatus       map[string]any
	EngineCoverage       []StageSummary
}

// SBOMEntry 是报告 sbom 字段的单条记录。
type SBOMEntry struct {
	Name          string   `json:"name"`
	Vendor        string   `json:"vendor"`
	Version       string   `json:"version"`
	LicenseName   string   `json:"license_name"`
	LicenseSpdxID string   `json:"license_spdx_id"`
	Purl          string   `json:"purl"`
	Paths         []string `json:"paths"`
}

// ---- 报告 JSON 输出结构（字段名/结构逐一对齐 Python JSONRenderer）----

// ReportEngine 是报告 engine 段。
type ReportEngine struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ReportSummary 是报告 summary 段。
type ReportSummary struct {
	TotalComponents      int             `json:"total_components"`
	VulnerableComponents int             `json:"vulnerable_components"`
	TotalFindings        int             `json:"total_findings"`
	OverallScore         float64         `json:"overall_score"`
	OverallLevel         string          `json:"overall_level"`
	DimensionScores      DimensionScores `json:"dimension_scores"`
}

// FindingJSON 是单条发现的报告形态（schemaVersion=1）。
type FindingJSON struct {
	SchemaVersion    int            `json:"schemaVersion"`
	RuleID           string         `json:"rule_id"`
	RuleName         string         `json:"rule_name"`
	Category         string         `json:"category"`
	Severity         string         `json:"severity"`
	Description      string         `json:"description"`
	Recommendation   string         `json:"recommendation"`
	ExtraData        map[string]any `json:"extra_data"`
	ComponentName    string         `json:"component_name"`
	ComponentVersion string         `json:"component_version"`
	Status           string         `json:"status"`
}

// VulnerabilityJSON 是报告里 matched_vulnerabilities 的条目形态。
type VulnerabilityJSON struct {
	ID              string `json:"id"`
	CveID           string `json:"cve_id"`
	CnnvdID         string `json:"cnnvd_id"`
	CnvdID          string `json:"cnvd_id"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Suggestion      string `json:"suggestion"`
	AttackType      string `json:"attack_type"`
	SecurityLevelID int    `json:"security_level_id"`
	ExploitLevelID  int    `json:"exploit_level_id"`
	Source          string `json:"source"`
	AffectedVersion string `json:"affected_version"`
}

// ComponentJSON 是报告 components 段的条目形态。
type ComponentJSON struct {
	Name                   string              `json:"name"`
	Vendor                 string              `json:"vendor"`
	Version                string              `json:"version"`
	Language               string              `json:"language"`
	Purl                   string              `json:"purl"`
	LicenseName            string              `json:"license_name"`
	LicenseSpdxID          string              `json:"license_spdx_id"`
	Paths                  []string            `json:"paths"`
	RiskScore              float64             `json:"risk_score"`
	RiskLevel              string              `json:"risk_level"`
	SuggestedFix           map[string]any      `json:"suggested_fix"`
	MatchedVulnerabilities []VulnerabilityJSON `json:"matched_vulnerabilities"`
	Findings               []FindingJSON       `json:"findings"`
}

// ReportJSON 是 report.json 的顶层形态。
type ReportJSON struct {
	SchemaVersion         string          `json:"schemaVersion"`
	ProjectName           string          `json:"project_name"`
	ScanTime              string          `json:"scan_time"`
	Engine                ReportEngine    `json:"engine"`
	Summary               ReportSummary   `json:"summary"`
	DimensionScores       DimensionScores `json:"dimension_scores"`
	RiskLevelDistribution map[string]int  `json:"risk_level_distribution"`
	Findings              []FindingJSON   `json:"findings"`
	Components            []ComponentJSON `json:"components"`
	SBOM                  []SBOMEntry     `json:"sbom"`
	ExecutiveSummary      any             `json:"executive_summary"`
	ComplianceResults     any             `json:"compliance_results"`
	DetectorStatus        map[string]any  `json:"detector_status"`
}

// ResultJSON 是 result.json 的顶层形态（对应 scanner_runtime.run_task）。
type ResultJSON struct {
	BusinessTaskID  string  `json:"business_task_id"`
	ProjectID       any     `json:"project_id"`
	ProjectName     string  `json:"project_name"`
	OverallScore    float64 `json:"overall_score"`
	OverallLevel    string  `json:"overall_level"`
	TotalComponents int     `json:"total_components"`
	TotalFindings   int     `json:"total_findings"`
}

// ToFindingJSON 把内部 Finding 转为报告形态。
func ToFindingJSON(f Finding) FindingJSON {
	extra := f.ExtraData
	if extra == nil {
		extra = map[string]any{}
	}
	status := f.Status
	if status == "" {
		status = "open"
	}
	return FindingJSON{
		SchemaVersion:    1,
		RuleID:           f.RuleID,
		RuleName:         f.RuleName,
		Category:         f.Category,
		Severity:         f.Severity,
		Description:      f.Description,
		Recommendation:   f.Recommendation,
		ExtraData:        extra,
		ComponentName:    f.ComponentName,
		ComponentVersion: f.ComponentVersion,
		Status:           status,
	}
}

// RenderReportJSON 把 Report 转为与 Python JSONRenderer.render_to_dict 相同的结构。
func RenderReportJSON(report *Report) ReportJSON {
	findings := make([]FindingJSON, 0, len(report.AllFindings))
	for _, f := range report.AllFindings {
		findings = append(findings, ToFindingJSON(f))
	}
	components := make([]ComponentJSON, 0, len(report.EnhancedComponents))
	for _, ec := range report.EnhancedComponents {
		paths := ec.Component.Paths
		if paths == nil {
			paths = []string{}
		}
		vulns := make([]VulnerabilityJSON, 0, len(ec.MatchedVulnerabilities))
		for _, v := range ec.MatchedVulnerabilities {
			vulns = append(vulns, VulnerabilityJSON{
				ID:              v.ID,
				CveID:           v.CveID,
				CnnvdID:         v.CnnvdID,
				CnvdID:          v.CnvdID,
				Name:            v.Name,
				Description:     v.Description,
				Suggestion:      v.Suggestion,
				AttackType:      v.AttackType,
				SecurityLevelID: v.SecurityLevelID,
				ExploitLevelID:  v.ExploitLevelID,
				Source:          v.Source,
				AffectedVersion: v.AffectedVersion,
			})
		}
		compFindings := make([]FindingJSON, 0, len(ec.Findings))
		for _, f := range ec.Findings {
			compFindings = append(compFindings, ToFindingJSON(f))
		}
		fix := ec.SuggestedFix
		if fix == nil {
			fix = map[string]any{}
		}
		components = append(components, ComponentJSON{
			Name:                   ec.Component.Name,
			Vendor:                 ec.Component.Vendor,
			Version:                ec.Component.Version,
			Language:               ec.Component.Language,
			Purl:                   ec.Component.Purl,
			LicenseName:            ec.Component.LicenseName,
			LicenseSpdxID:          ec.Component.LicenseSpdxID,
			Paths:                  paths,
			RiskScore:              ec.RiskScore,
			RiskLevel:              ec.RiskLevel,
			SuggestedFix:           fix,
			MatchedVulnerabilities: vulns,
			Findings:               compFindings,
		})
	}
	sbom := report.SBOMEntries
	if sbom == nil {
		sbom = []SBOMEntry{}
	}
	detector := report.DetectorStatus
	if detector == nil {
		detector = map[string]any{}
	}
	toolName := report.ToolName
	if toolName == "" {
		toolName = "OpenSCA Scanner"
	}
	engineVersion := report.EngineVersion
	if engineVersion == "" {
		engineVersion = "1.0.0"
	}
	return ReportJSON{
		SchemaVersion: "1.0",
		ProjectName:   report.ProjectName,
		ScanTime:      report.ScanTime,
		Engine: ReportEngine{
			Name:    toolName,
			Version: engineVersion,
		},
		Summary: ReportSummary{
			TotalComponents:      report.TotalComponents,
			VulnerableComponents: report.VulnerableComponents,
			TotalFindings:        len(report.AllFindings),
			OverallScore:         report.OverallScore,
			OverallLevel:         report.OverallLevel,
			DimensionScores:      report.DimensionScores,
		},
		DimensionScores:       report.DimensionScores,
		RiskLevelDistribution: CalcRiskDistribution(report.EnhancedComponents),
		Findings:              findings,
		Components:            components,
		SBOM:                  sbom,
		ExecutiveSummary:      report.ExecutiveSummary,
		ComplianceResults:     report.ComplianceResults,
		DetectorStatus:        detector,
	}
}

// CalcRiskDistribution 统计组件风险等级分布（对齐 JSONRenderer._calc_risk_distribution）。
func CalcRiskDistribution(components []EnhancedComponent) map[string]int {
	dist := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"safe":     0,
		"unknown":  0,
	}
	for _, ec := range components {
		level := ec.RiskLevel
		if level == "" {
			level = "unknown"
		}
		dist[level]++
	}
	return dist
}
