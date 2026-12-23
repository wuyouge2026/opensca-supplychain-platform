package scan

// InternalReportJSON 把 Report 序列化为 Python core/models.py::Report 的「内部模型」形态
// （enhanced_components / all_findings / sbom_entries / dimension_scores ...）。
//
// 用途：Go 扫描器把 report.json（JSONRenderer 形态）写入对象存储供 Spring 入库；
// 需要生成 HTML/PDF 时，通过 opensca-doc sidecar 的 /api/internal/reports/render 端点渲染，
// 该端点的负载契约是 “Report(**report)“（内部模型形态），而不是 JSONRenderer 形态。
// 两种形态字段名不同（enhanced_components vs components），因此单独提供本函数。
func InternalReportJSON(report *Report) map[string]any {
	if report == nil {
		return map[string]any{}
	}
	components := make([]map[string]any, 0, len(report.EnhancedComponents))
	for _, ec := range report.EnhancedComponents {
		vulns := make([]map[string]any, 0, len(ec.MatchedVulnerabilities))
		for _, v := range ec.MatchedVulnerabilities {
			vulns = append(vulns, map[string]any{
				"id":                v.ID,
				"cve_id":            v.CveID,
				"cnnvd_id":          v.CnnvdID,
				"cnvd_id":           v.CnvdID,
				"name":              v.Name,
				"description":       v.Description,
				"suggestion":        v.Suggestion,
				"attack_type":       v.AttackType,
				"release_date":      v.ReleaseDate,
				"security_level_id": v.SecurityLevelID,
				"exploit_level_id":  v.ExploitLevelID,
				"source":            v.Source,
				"component_name":    v.ComponentName,
				"affected_version":  v.AffectedVersion,
			})
		}
		findings := make([]map[string]any, 0, len(ec.Findings))
		for _, f := range ec.Findings {
			findings = append(findings, findingModelMap(f))
		}
		paths := ec.Component.Paths
		if paths == nil {
			paths = []string{}
		}
		rawMeta := ec.Component.RawMetadata
		if rawMeta == nil {
			rawMeta = map[string]any{}
		}
		fix := ec.SuggestedFix
		if fix == nil {
			fix = map[string]any{}
		}
		components = append(components, map[string]any{
			"component": map[string]any{
				"name":            ec.Component.Name,
				"vendor":          ec.Component.Vendor,
				"version":         ec.Component.Version,
				"language":        ec.Component.Language,
				"paths":           paths,
				"purl":            ec.Component.Purl,
				"license_name":    ec.Component.LicenseName,
				"license_spdx_id": ec.Component.LicenseSpdxID,
				"raw_metadata":    rawMeta,
			},
			"matched_vulnerabilities": vulns,
			"findings":                findings,
			"risk_score":              ec.RiskScore,
			"risk_level":              ec.RiskLevel,
			"suggested_fix":           fix,
		})
	}
	allFindings := make([]map[string]any, 0, len(report.AllFindings))
	for _, f := range report.AllFindings {
		allFindings = append(allFindings, findingModelMap(f))
	}
	sbom := make([]map[string]any, 0, len(report.SBOMEntries))
	for _, e := range report.SBOMEntries {
		paths := e.Paths
		if paths == nil {
			paths = []string{}
		}
		sbom = append(sbom, map[string]any{
			"name":            e.Name,
			"vendor":          e.Vendor,
			"version":         e.Version,
			"license_name":    e.LicenseName,
			"license_spdx_id": e.LicenseSpdxID,
			"purl":            e.Purl,
			"paths":           paths,
		})
	}
	coverage := make([]map[string]any, 0, len(report.EngineCoverage))
	for _, s := range report.EngineCoverage {
		item := map[string]any{
			"stage":    s.Stage,
			"ran":      s.Ran,
			"degraded": s.Degraded,
			"findings": s.Findings,
			"error":    s.Error,
		}
		if s.Note != "" {
			item["note"] = s.Note
		}
		coverage = append(coverage, item)
	}
	detector := report.DetectorStatus
	if detector == nil {
		detector = map[string]any{}
	}
	return map[string]any{
		"project_name":          report.ProjectName,
		"scan_time":             report.ScanTime,
		"engine_version":        report.EngineVersion,
		"total_components":      report.TotalComponents,
		"vulnerable_components": report.VulnerableComponents,
		"overall_score":         report.OverallScore,
		"overall_level":         report.OverallLevel,
		"dimension_scores": map[string]any{
			"vulnerability_density": report.DimensionScores.VulnerabilityDensity,
			"exploit_difficulty":    report.DimensionScores.ExploitDifficulty,
			"license_risk":          report.DimensionScores.LicenseRisk,
			"source_risk":           report.DimensionScores.SourceRisk,
			"version_policy":        report.DimensionScores.VersionPolicy,
			"malicious_risk":        report.DimensionScores.MaliciousRisk,
			"deprecated":            report.DimensionScores.Deprecated,
		},
		"enhanced_components": components,
		"all_findings":        allFindings,
		"sbom_entries":        sbom,
		"tool_name":           report.ToolName,
		"tool_version":        report.ToolVersion,
		"executive_summary":   report.ExecutiveSummary,
		"compliance_results":  report.ComplianceResults,
		"detector_status":     detector,
		"engine_coverage":     coverage,
	}
}

func findingModelMap(f Finding) map[string]any {
	extra := f.ExtraData
	if extra == nil {
		extra = map[string]any{}
	}
	status := f.Status
	if status == "" {
		status = "open"
	}
	return map[string]any{
		"rule_id":           f.RuleID,
		"rule_name":         f.RuleName,
		"category":          f.Category,
		"severity":          f.Severity,
		"description":       f.Description,
		"recommendation":    f.Recommendation,
		"extra_data":        extra,
		"component_name":    f.ComponentName,
		"component_version": f.ComponentVersion,
		"status":            status,
	}
}
