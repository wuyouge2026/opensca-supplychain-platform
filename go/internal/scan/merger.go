package scan

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// 本文件是 Python opensca_scanner/core/aggregator/result_merger.py 与
// sarif_reader.py 的 Go 移植（仅覆盖 Go 主路径已接入的引擎：trivy / semgrep /
// osv-scanner / depreach / jelly / zizmor / 通用外部发现）。

var severitySet = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}

var severityCN = map[string]string{"极危": "critical", "高危": "high", "中危": "medium", "低危": "low", "信息": "info"}

var reCVEInText = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// NormalizeSeverity 把严重程度归一成 critical/high/medium/low/info。
// 支持等级、中文等级、CVSS 分值（>=9 critical / >=7 high / >=4 medium / 其余 low）。
func NormalizeSeverity(value any) string {
	if value == nil {
		return "medium"
	}
	text := strings.TrimSpace(pyString(value))
	if text == "" {
		return "medium"
	}
	lowered := strings.ToLower(text)
	if severitySet[lowered] {
		return lowered
	}
	if mapped, ok := severityCN[text]; ok {
		return mapped
	}
	score, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return lowered
	}
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

// UpgradeRecommendation 生成升级建议文案（对齐 upgrade_recommendation）。
func UpgradeRecommendation(pkgName string, fixedVersion any, pkgVersion string) string {
	target := strings.TrimSpace(pyStringOr(fixedVersion, ""))
	head := fmt.Sprintf("升级 %s %s", pkgName, pkgVersion)
	if pkgVersion == "" {
		head = fmt.Sprintf("升级 %s", pkgName)
	}
	if target != "" {
		return fmt.Sprintf("%s 至 %s", head, target)
	}
	return fmt.Sprintf("%s 至上游修复版本（上游未提供版本号，请查该组件对应 advisory / CHANGELOG 确认）", head)
}

// pyString 模拟 Python str() 的常用标量形态。
func pyString(v any) string {
	if v == nil {
		return "None"
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		s := strconv.FormatFloat(x, 'g', -1, 64)
		if !strings.ContainsAny(s, ".eE") {
			s += ".0"
		}
		return s
	case float32:
		s := strconv.FormatFloat(float64(x), 'g', -1, 32)
		if !strings.ContainsAny(s, ".eE") {
			s += ".0"
		}
		return s
	default:
		return fmt.Sprint(x)
	}
}

func pyStringOr(v any, fallback string) string {
	if v == nil {
		return fallback
	}
	return pyString(v)
}

func getStr(m map[string]any, key, fallback string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	return pyString(v)
}

func getFloat(m map[string]any, key string, fallback float64) float64 {
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	if f, ok := toFloat(v); ok {
		return f
	}
	return fallback
}

func getInt(m map[string]any, key string, fallback int) int {
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	default:
		if f, ok := toFloat(x); ok {
			return int(f)
		}
		return fallback
	}
}

func getBoolPtr(m map[string]any, key string) *bool {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	if b, ok := v.(bool); ok {
		return &b
	}
	return nil
}

func getStrSlice(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return []string{}
	}
	list, ok := v.([]any)
	if !ok {
		if ss, ok := v.([]string); ok {
			if ss == nil {
				return []string{}
			}
			return ss
		}
		return []string{}
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if item == nil {
			continue
		}
		out = append(out, pyString(item))
	}
	return out
}

// pyBasename 模拟 Python os.path.basename（同时接受 / 与 \ 作为分隔符，
// 与 Windows 上生成 golden 的 Python 行为一致）。
func pyBasename(p string) string {
	p = strings.TrimRight(p, "/\\")
	if p == "" {
		return ""
	}
	idx := strings.LastIndexAny(p, "/\\")
	if idx < 0 {
		return p
	}
	return p[idx+1:]
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// PublicPath 把扫描临时目录前缀剥离为仓库相对路径（对齐 evidence_paths.public_path）。
func PublicPath(raw string) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	// 先处理 opensca-scan-<id>/project|src/ 前缀
	if idx := strings.Index(text, "opensca-scan-"); idx >= 0 {
		rest := text[idx+len("opensca-scan-"):]
		if sep := strings.IndexAny(rest, "/\\"); sep >= 0 {
			after := rest[sep+1:]
			for _, dir := range []string{"project/", "project\\", "src/", "src\\"} {
				if strings.HasPrefix(after, dir) {
					after = after[len(dir):]
					break
				}
			}
			text = after
		}
	}
	// 对齐 Python _TMP_PREFIX = ^(?:/tmp/|/var/folders/[^ ]+/)[^/\\]+[/\\]
	if strings.HasPrefix(text, "/tmp/") {
		rest := text[len("/tmp/"):]
		if sep := strings.IndexAny(rest, "/\\"); sep >= 0 {
			text = rest[sep+1:]
		}
	} else if strings.HasPrefix(text, "/var/folders/") {
		// [^ ]+ 贪婪匹配到最后一个分隔符前，再吃掉一段目录；效果是去掉除末段外的目录前缀。
		if sep := strings.LastIndexAny(text, "/\\"); sep >= 0 {
			text = text[sep+1:]
		}
	}
	return strings.TrimLeft(text, "/\\")
}

// DeduplicateFindings 对 Finding 去重（对齐 ResultMerger.deduplicate_findings）。
//
// key = rule_id|component_name|component_version|file_path|start_line|line|end_line|url|endpoint
// strategy: standard / aggressive / minimal。
func DeduplicateFindings(findings []Finding, strategy string) []Finding {
	if strategy == "" {
		strategy = "standard"
	}
	deduped := map[string]*Finding{}
	order := make([]string, 0, len(findings))
	for _, finding := range findings {
		extra := finding.ExtraData
		if extra == nil {
			extra = map[string]any{}
		}
		parts := make([]string, 0, 9)
		parts = append(parts, finding.RuleID, finding.ComponentName, finding.ComponentVersion)
		for _, k := range []string{"file_path", "start_line", "line", "end_line", "url", "endpoint"} {
			v, ok := extra[k]
			if !ok {
				parts = append(parts, "")
			} else {
				parts = append(parts, pyString(v))
			}
		}
		key := strings.Join(parts, "|")
		existing, exists := deduped[key]
		if !exists {
			fCopy := cloneFinding(finding)
			deduped[key] = &fCopy
			order = append(order, key)
			continue
		}
		if strategy == "minimal" {
			continue
		}
		merged := NewFinding()
		merged.RuleID = finding.RuleID
		merged.RuleName = finding.RuleName
		merged.Category = finding.Category
		merged.Severity = finding.Severity
		merged.Description = finding.Description
		merged.Recommendation = finding.Recommendation
		// standard/aggressive 去重不能再丢掉先到 finding 的可达性/情报字段：
		// Trivy/OSV 后到时不携带 DepReach reachability，若直接 clone finding.ExtraData
		// 会把可达性折扣与摘要证据全部抹掉。这里先保留已有字段，再用新 finding 补齐。
		merged.ExtraData = cloneMap(existing.ExtraData)
		for k, v := range finding.ExtraData {
			if k == "source" {
				continue
			}
			if isReachabilityExtraKey(k) && extraValuePresent(existing.ExtraData[k]) {
				continue
			}
			merged.ExtraData[k] = v
		}
		sourceSet := map[string]bool{}
		for _, s := range strings.Split(getStr(existing.ExtraData, "source", ""), "+") {
			if t := strings.TrimSpace(s); t != "" {
				sourceSet[t] = true
			}
		}
		for _, s := range strings.Split(getStr(finding.ExtraData, "source", ""), "+") {
			if t := strings.TrimSpace(s); t != "" {
				sourceSet[t] = true
			}
		}
		if len(sourceSet) > 0 {
			sources := make([]string, 0, len(sourceSet))
			for s := range sourceSet {
				sources = append(sources, s)
			}
			sort.Strings(sources)
			merged.ExtraData["source"] = strings.Join(sources, "+")
		} else {
			delete(merged.ExtraData, "source")
		}
		merged.ComponentName = finding.ComponentName
		merged.ComponentVersion = finding.ComponentVersion

		if existing.RuleName != "" && merged.RuleName == "" {
			merged.RuleName = existing.RuleName
		}
		if existing.Description != "" && merged.Description == "" {
			merged.Description = existing.Description
		}
		if existing.Severity != "" && merged.Severity == "" {
			merged.Severity = existing.Severity
		}
		if existing.Recommendation != "" && merged.Recommendation == "" {
			merged.Recommendation = existing.Recommendation
		}
		if strategy == "aggressive" {
			oldCVSS := getFloat(existing.ExtraData, "cvss_score", 0)
			newCVSS := getFloat(merged.ExtraData, "cvss_score", 0)
			if oldCVSS > newCVSS {
				merged.ExtraData["cvss_score"] = oldCVSS
			}
		}
		deduped[key] = &merged
	}
	out := make([]Finding, 0, len(order))
	for _, key := range order {
		out = append(out, *deduped[key])
	}
	return out
}

func isReachabilityExtraKey(key string) bool {
	switch key {
	case "reachability", "is_reachable", "is_called", "purl", "source":
		return true
	}
	return false
}

func extraValuePresent(v any) bool {
	if v == nil {
		return false
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t) != ""
	case map[string]any:
		return len(t) > 0
	}
	return true
}

func cloneMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneFinding(f Finding) Finding {
	f.ExtraData = cloneMap(f.ExtraData)
	return f
}

// externalBaseScore 把外部引擎的 CVSS/严重度映射到风险基础分（0-100）。
// 不能把所有外部发现固定为 70：CVSS 高分与 info 级发现必须体现差异。
func externalBaseScore(calc *ScoreCalculator, severity string, cvss float64) float64 {
	risk := func(key string) float64 {
		if calc != nil {
			if value, ok := calc.RiskBaseScores[key]; ok {
				return value
			}
		}
		return RiskBaseScores[key]
	}
	if cvss > 0 {
		switch {
		case cvss >= 9.0:
			return risk("vulnerability.cvss_9_10")
		case cvss >= 7.0:
			return risk("vulnerability.cvss_7_9")
		case cvss >= 4.0:
			return risk("vulnerability.cvss_4_7")
		default:
			return risk("vulnerability.cvss_0_4")
		}
	}
	if score, ok := SeverityBaseScores[NormalizeSeverity(severity)]; ok {
		return score
	}
	return risk("vulnerability.cvss_7_9")
}

// MergeToFindingsTrivy 把 Trivy 标准化条目转为 Finding。
func MergeToFindingsTrivy(items []map[string]any, calc *ScoreCalculator) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		f := NewFinding()
		f.RuleID = getStr(item, "id", "")
		if f.RuleID == "" {
			f.RuleID = "TRIVY_UNKNOWN"
		}
		pkg := getStr(item, "package_name", "")
		pkgVersion := getStr(item, "package_version", "")
		f.RuleName = "Trivy: " + pkg
		f.Category = "vulnerability"
		f.Severity = getStr(item, "severity", "medium")
		f.Description = fmt.Sprintf("[Trivy] %s - %s@%s", getStr(item, "title", ""), pkg, pkgVersion)
		f.Recommendation = UpgradeRecommendation(pkg, item["fixed_version"], "")
		f.ExtraData = map[string]any{
			"source":        "trivy",
			"cvss_score":    getFloat(item, "cvss_score", 0.0),
			"fixed_version": getStr(item, "fixed_version", ""),
			"pkg_path":      getStr(item, "pkg_path", ""),
			"pkg_type":      getStr(item, "pkg_type", ""),
			"references":    getStrSlice(item, "references"),
			"base_score":    externalBaseScore(calc, f.Severity, getFloat(item, "cvss_score", 0)),
		}
		f.ComponentName = pkg
		f.ComponentVersion = pkgVersion
		findings = append(findings, f)
	}
	return findings
}

// MergeToFindingsSemgrep 把 Semgrep 标准化条目转为 Finding。
func MergeToFindingsSemgrep(items []map[string]any, calc *ScoreCalculator) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		f := NewFinding()
		ruleID := getStr(item, "id", "")
		if ruleID == "" {
			ruleID = "SEMGREP_UNKNOWN"
		}
		f.RuleID = ruleID
		f.RuleName = "Semgrep: " + truncateRunes(getStr(item, "title", ""), 60)
		if getStr(item, "cve", "") != "" {
			f.Category = "vulnerability"
		} else {
			f.Category = "code_quality"
		}
		f.Severity = getStr(item, "severity", "medium")
		filePath := getStr(item, "file_path", "")
		startLine := getInt(item, "start_line", 0)
		f.Description = fmt.Sprintf("[Semgrep] %s - %s:%d",
			getStr(item, "description", ""), PublicPath(filePath), startLine)
		fix := getStr(item, "fix", "")
		if fix != "" {
			f.Recommendation = "建议修复代码: " + truncateRunes(fix, 200)
		} else {
			f.Recommendation = fmt.Sprintf("请检查 %s 第 %d 行的代码安全问题", filePath, startLine)
		}
		f.ExtraData = map[string]any{
			"source":       "semgrep",
			"file_path":    PublicPath(filePath),
			"start_line":   startLine,
			"end_line":     getInt(item, "end_line", 0),
			"code_snippet": getStr(item, "code_snippet", ""),
			"fix":          fix,
			"cve":          getStr(item, "cve", ""),
			"references":   getStrSlice(item, "references"),
			"base_score":   externalBaseScore(calc, f.Severity, getFloat(item, "cvss_score", 0)),
		}
		f.ComponentName = pyBasename(filePath)
		f.ComponentVersion = ""
		findings = append(findings, f)
	}
	return findings
}

// MergeToFindingsDepreach 把 DepReach 标准化条目转为 Finding。
func MergeToFindingsDepreach(items []map[string]any, calc *ScoreCalculator) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		pkg := getStr(item, "package_name", "")
		pkgVersion := getStr(item, "package_version", "")
		reach, _ := item["reachability"].(map[string]any)
		isReachable := depreachReachable(reach)
		prefix := "[DepReach]"
		if isReachable {
			prefix = "[DepReach][REACHABLE]"
		}
		f := NewFinding()
		ruleID := getStr(item, "id", "")
		if ruleID == "" {
			ruleID = "DEPREACH_UNKNOWN"
		}
		f.RuleID = ruleID
		f.RuleName = "DepReach: " + pkg
		f.Category = "vulnerability"
		f.Severity = getStr(item, "severity", "medium")
		f.Description = fmt.Sprintf("%s %s - %s@%s", prefix, truncateRunes(getStr(item, "description", ""), 200), pkg, pkgVersion)
		f.Recommendation = UpgradeRecommendation(pkg, item["fixed_version"], pkgVersion)
		reachVal := any(map[string]any{})
		if reach != nil {
			reachVal = reach
		}
		f.ExtraData = map[string]any{
			"source":        "depreach",
			"cvss_score":    getFloat(item, "cvss_score", 0.0),
			"fixed_version": getStr(item, "fixed_version", ""),
			"purl":          getStr(item, "purl", ""),
			"cwe":           getStr(item, "cwe", ""),
			"reachability":  reachVal,
			"is_reachable":  isReachable,
			"references":    getStrSlice(item, "references"),
			"base_score":    externalBaseScore(calc, f.Severity, getFloat(item, "cvss_score", 0)),
		}
		f.ComponentName = pkg
		f.ComponentVersion = pkgVersion
		findings = append(findings, f)
	}
	return findings
}

func depreachReachable(reach map[string]any) bool {
	if len(reach) == 0 {
		return false
	}
	for _, info := range reach {
		if m, ok := info.(map[string]any); ok && truthy(m["is_reachable"]) {
			return true
		}
	}
	return false
}

// MergeToFindingsOSV 把 OSV-Scanner 标准化条目转为 Finding。
func MergeToFindingsOSV(items []map[string]any, calc *ScoreCalculator) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		pkg := getStr(item, "package_name", "")
		pkgVersion := getStr(item, "package_version", "")
		called := getBoolPtr(item, "is_called")
		prefix := "[OSV-Scanner]"
		if called != nil {
			if *called {
				prefix = "[OSV-Scanner][CALLED]"
			} else {
				prefix = "[OSV-Scanner][NOT_CALLED]"
			}
		}
		f := NewFinding()
		ruleID := getStr(item, "id", "")
		if ruleID == "" {
			ruleID = "OSVSCANNER_UNKNOWN"
		}
		f.RuleID = ruleID
		f.RuleName = "OSV-Scanner: " + pkg
		f.Category = "vulnerability"
		f.Severity = getStr(item, "severity", "medium")
		f.Description = fmt.Sprintf("%s %s - %s@%s", prefix, truncateRunes(getStr(item, "description", ""), 200), pkg, pkgVersion)
		f.Recommendation = UpgradeRecommendation(pkg, item["fixed_version"], pkgVersion)
		var isCalled any
		if called != nil {
			isCalled = *called
		}
		f.ExtraData = map[string]any{
			"source":        "osv-scanner",
			"cvss_score":    getFloat(item, "cvss_score", 0.0),
			"fixed_version": getStr(item, "fixed_version", ""),
			"ecosystem":     getStr(item, "ecosystem", ""),
			"osv_id":        getStr(item, "osv_id", ""),
			"is_called":     isCalled,
			"references":    getStrSlice(item, "references"),
			"base_score":    externalBaseScore(calc, f.Severity, getFloat(item, "cvss_score", 0)),
		}
		f.ComponentName = pkg
		f.ComponentVersion = pkgVersion
		findings = append(findings, f)
	}
	return findings
}

// MergeToFindingsJelly 把 Jelly 标准化条目转为 Finding。
func MergeToFindingsJelly(items []map[string]any, calc *ScoreCalculator) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		ruleID := getStr(item, "id", "")
		if ruleID == "" {
			ruleID = "JELLY_UNKNOWN"
		}
		vulnID := getStr(item, "vuln_id", "")
		fileName := getStr(item, "file_name", "")
		f := NewFinding()
		f.RuleID = ruleID
		f.RuleName = "Jelly: " + vulnID
		f.Category = "vulnerability"
		f.Severity = getStr(item, "severity", "medium")
		f.Description = fmt.Sprintf("[Jelly] %s - %d 处匹配", getStr(item, "description", ""), getInt(item, "match_count", 0))
		f.Recommendation = fmt.Sprintf("请审查 %s 中的 %s 漏洞匹配", fileName, vulnID)
		var locations any = []any{}
		if v, ok := item["locations"]; ok && v != nil {
			locations = v
		}
		f.ExtraData = map[string]any{
			"source":      "jelly",
			"vuln_id":     vulnID,
			"locations":   locations,
			"match_count": getInt(item, "match_count", 0),
			"file_name":   fileName,
			"base_score":  externalBaseScore(calc, f.Severity, getFloat(item, "cvss_score", 0)),
		}
		if fileName != "" {
			parts := strings.Split(fileName, "/")
			f.ComponentName = parts[len(parts)-1]
		}
		f.ComponentVersion = ""
		findings = append(findings, f)
	}
	return findings
}

// MergeExternalFindings 是通用外部发现转换器（zizmor/secret/provenance/dast 等）。
func MergeExternalFindings(items []map[string]any, source, category, defaultRule string, calc *ScoreCalculator) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		ruleID := getStr(item, "id", "")
		if ruleID == "" {
			ruleID = getStr(item, "rule_id", defaultRule)
		}
		title := getStr(item, "title", "")
		if title == "" {
			title = getStr(item, "name", ruleID)
		}
		filePath := getStr(item, "file_path", "")
		if filePath == "" {
			filePath = getStr(item, "target", "")
		}
		if filePath == "" {
			filePath = getStr(item, "url", "")
		}
		description := getStr(item, "description", "")
		if filePath != "" {
			if description != "" {
				description = description + " (" + filePath + ")"
			} else {
				description = filePath
			}
		}
		extra := map[string]any{}
		if rawExtra, ok := item["extra_data"].(map[string]any); ok {
			for k, v := range rawExtra {
				extra[k] = v
			}
		}
		src := getStr(item, "source", source)
		extra["source"] = src
		extra["file_path"] = getStr(item, "file_path", "")
		endpoint := getStr(item, "endpoint", "")
		if endpoint == "" {
			endpoint = getStr(item, "url", "")
		}
		extra["endpoint"] = endpoint
		var evidence any = map[string]any{}
		if v, ok := item["evidence"].(map[string]any); ok && v != nil {
			evidence = v
		}
		extra["evidence"] = evidence
		extra["target"] = getStr(item, "target", "")
		severity := getStr(item, "severity", "medium")
		extra["base_score"] = externalBaseScore(calc, severity, getFloat(item, "cvss_score", 0))

		cat := getStr(item, "category", category)
		rec := externalRecommendation(source, item)
		if description == "" {
			description = title
		}
		f := NewFinding()
		f.RuleID = ruleID
		f.RuleName = truncateRunes(source+": "+title, 120)
		f.Category = cat
		f.Severity = severity
		f.Description = description
		f.Recommendation = rec
		f.ExtraData = extra
		if filePath != "" {
			f.ComponentName = pyBasename(filePath)
		} else {
			f.ComponentName = source
		}
		f.ComponentVersion = ""
		findings = append(findings, f)
	}
	return findings
}

func externalRecommendation(source string, item map[string]any) string {
	if rec := getStr(item, "recommendation", ""); rec != "" {
		return rec
	}
	switch source {
	case "secret":
		return "立即移除仓库中的敏感信息，轮换相关密钥，并补充提交前密钥扫描。"
	case "provenance":
		return "补充构建来源证明、签名和制品摘要绑定，纳入交付证据包。"
	case "fuzzing":
		return "补充 fuzz target、语料和崩溃复现用例，并纳入 CI 回归。"
	case "iast":
		return "结合运行时调用链复核风险路径，并在目标环境验证修复效果。"
	case "dast":
		return "按动态扫描证据复现漏洞，修复后重新执行 DAST 验证。"
	default:
		return "请结合检测证据复核并制定修复措施。"
	}
}

// MergeToFindingsCICD 把 zizmor 的 SARIF 解析条目转为 Finding。
func MergeToFindingsCICD(items []map[string]any, calc *ScoreCalculator) []Finding {
	return MergeExternalFindings(items, "zizmor", "cicd", "CICD_UNKNOWN", calc)
}

// ParseSARIF 把 SARIF 2.1.0 文档映射为 Finding 字段列表（对齐 sarif_reader.parse_sarif）。
func ParseSARIF(sarif map[string]any, source, category string) []map[string]any {
	findings := []map[string]any{}
	runs, _ := sarif["runs"].([]any)
	for _, runRaw := range runs {
		run, ok := runRaw.(map[string]any)
		if !ok {
			continue
		}
		rules := map[string]map[string]any{}
		if tool, ok := run["tool"].(map[string]any); ok {
			if driver, ok := tool["driver"].(map[string]any); ok {
				if ruleList, ok := driver["rules"].([]any); ok {
					for _, rr := range ruleList {
						rule, ok := rr.(map[string]any)
						if !ok {
							continue
						}
						id := getStr(rule, "id", "")
						if id != "" {
							rules[id] = rule
						}
					}
				}
			}
		}
		results, _ := run["results"].([]any)
		for _, resRaw := range results {
			result, ok := resRaw.(map[string]any)
			if !ok {
				continue
			}
			ruleID := getStr(result, "ruleId", "")
			if ruleID == "" {
				if ruleRef, ok := result["rule"].(map[string]any); ok {
					ruleID = getStr(ruleRef, "id", "")
				}
			}
			meta := rules[ruleID]
			if meta == nil {
				meta = map[string]any{}
			}
			message := textOf(result["message"])
			title := textOf(meta["shortDescription"])
			if title == "" {
				title = message
			}
			if title == "" {
				title = ruleID
			}
			filePath, line := firstSARIFLocation(result)
			level := strings.ToLower(getStr(result, "level", "warning"))
			levelMap := map[string]string{"error": "high", "warning": "medium", "note": "low", "none": "low"}
			severity, ok := levelMap[level]
			if !ok {
				severity = "medium"
			}
			item := map[string]any{
				"id":          ruleID,
				"title":       title,
				"description": messageOr(message, title),
				"severity":    severity,
				"file_path":   filePath,
				"source":      source,
			}
			if ruleID == "" {
				item["id"] = strings.ToUpper(source) + "-UNKNOWN"
			}
			if line != nil {
				item["line"] = *line
			} else {
				item["line"] = nil
			}
			item["raw_rule_id"] = ruleID
			if category != "" {
				item["category"] = category
			}
			reference := strings.TrimSpace(getStr(meta, "helpUri", ""))
			if reference != "" {
				item["reference"] = reference
			}
			findings = append(findings, item)
		}
	}
	return findings
}

func textOf(value any) string {
	if m, ok := value.(map[string]any); ok {
		return strings.TrimSpace(getStr(m, "text", ""))
	}
	if value == nil {
		return ""
	}
	return strings.TrimSpace(pyString(value))
}

func messageOr(message, fallback string) string {
	if message == "" {
		return fallback
	}
	return message
}

func firstSARIFLocation(result map[string]any) (string, *int) {
	locs, _ := result["locations"].([]any)
	for _, locRaw := range locs {
		loc, ok := locRaw.(map[string]any)
		if !ok {
			continue
		}
		phys, _ := loc["physicalLocation"].(map[string]any)
		artifact, _ := phys["artifactLocation"].(map[string]any)
		uri := getStr(artifact, "uri", "")
		region, _ := phys["region"].(map[string]any)
		var line *int
		if region != nil {
			if v, ok := region["startLine"]; ok {
				if f, ok := v.(float64); ok && f == float64(int(f)) {
					iv := int(f)
					line = &iv
				}
			}
		}
		if uri != "" {
			return uri, line
		}
	}
	return "", nil
}

// ExtractCVEFromDescription 从文本提取 CVE 编号（对齐 _extract_cve_from_description）。
func ExtractCVEFromDescription(text string) string {
	if text == "" {
		return ""
	}
	m := reCVEInText.FindString(text)
	if m == "" {
		return ""
	}
	return strings.ToUpper(m)
}
