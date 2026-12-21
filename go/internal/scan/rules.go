package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// 本文件是 Python core/rules 中默认注册的 5 条规则的 Go 移植：
// CNVulnRule → MaliciousRule → SourceRiskRule → VersionPolicyRule → LicenseCheckRule。
// 执行顺序与 Python create_default_pipeline 保持一致（发现顺序影响去重与评分）。
//
// 未迁移（Phase 2 后续）：LicenseCompatibilityRule（多许可证组合）、
// ComponentLifecycleRule（EOL）、ActivityScoreRule、ContainerConfigRule、AIMaliciousRule。

// RuleFlags 控制规则启用状态（对应 ScanEngine 的 enable_* 开关）。
type RuleFlags struct {
	CNVuln        bool
	Malicious     bool
	SourceRisk    bool
	VersionPolicy bool
	LicenseCheck  bool
	// LicenseCompat 对应 enable_license_compat（ScanEngine 恒为 true）。
	LicenseCompat bool
	// ContainerCheck 对应 enable_container_check（默认 false）。
	ContainerCheck bool
	// Lifecycle 对应 enable_lifecycle_check（默认 false）。
	Lifecycle bool
	// Activity 对应 enable_activity_check（默认 false；ACTIVITY_SCORE_001）。
	Activity bool
}

// DefaultRuleFlags 返回与 Python ScanEngine 默认值一致的开关。
func DefaultRuleFlags() RuleFlags {
	return RuleFlags{
		CNVuln: true, Malicious: true, SourceRisk: true, VersionPolicy: true,
		LicenseCheck: true, LicenseCompat: true,
	}
}

type cnVulnEntry struct {
	Vendor          string `json:"vendor"`
	Product         string `json:"product"`
	VersionRange    string `json:"version_range"`
	Language        string `json:"language"`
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
}

type maliciousEntry struct {
	Name        string `json:"name"`
	Product     string `json:"product"`
	Type        string `json:"type"`
	Language    string `json:"language"`
	Target      string `json:"target"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Source      string `json:"source"`
	Reference   string `json:"reference"`
}

type sourceRiskEntry struct {
	Domain      string `json:"domain"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
}

type licenseEntry struct {
	SpdxID       string   `json:"spdx_id"`
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	OsiApproved  bool     `json:"osi_approved"`
	Description  string   `json:"description"`
	Restrictions []string `json:"restrictions"`
}

// RuleData 是规则所依赖的数据文件（缺失时对应规则 0 产出，与 Python 一致）。
type RuleData struct {
	RulesDir      string
	CNVuln        []cnVulnEntry
	Malicious     []maliciousEntry
	SourceRisk    []sourceRiskEntry
	LicenseDB     []licenseEntry
	MissingFiles  []string
	FilePresent   map[string]bool
	CNVulnPath    string
	MaliciousPath string
	SourcePath    string
	LicensePath   string
	// CNVulnSQLite 是解析出的国内漏洞库 SQLite 路径（非空时优先于 JSON）；
	// CNVulnSQLiteRecords 是表内记录数（用于覆盖摘要与 dataReadiness）。
	CNVulnSQLite        string
	CNVulnSQLiteRecords int
	// EOLDB 是组件生命周期规则的 EOL 表（rules_dir/eol-db.json 可用时覆盖，否则内置表）。
	EOLDB []eolEntry
	// CustomRules 是自定义规则目录加载的规则（CustomRulesPath；按 priority 稳定排序执行）。
	CustomRules []CustomRule
	// AIMaliciousEnabled / AIMaliciousFindings 由 Scanner 经 opensca-ai sidecar 批量推理注入（priority=25）。
	AIMaliciousEnabled  bool
	AIMaliciousFindings map[string][]Finding
	// ActivitySnapshot 是 <rules_dir>/activity-snapshot.json 加载结果（Phase 3d，ActivityScoreRule）。
	ActivitySnapshot         map[string]map[string]any
	ActivitySnapshotDataDate string
	ActivitySnapshotPath     string
	ActivitySnapshotPresent  bool
	ActivityCache            map[string]activityRepoInfo
}

func loadJSONFile(path string, out any) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

// LoadRuleData 从 rulesDir 加载默认规则数据文件。
func LoadRuleData(rulesDir string) *RuleData {
	data := &RuleData{
		RulesDir:    rulesDir,
		FilePresent: map[string]bool{},
		CNVuln:      []cnVulnEntry{},
		Malicious:   []maliciousEntry{},
		SourceRisk:  []sourceRiskEntry{},
		LicenseDB:   []licenseEntry{},
		EOLDB:       LoadEOLDB(lifecycleEOLDBPath(rulesDir)),
	}
	data.ActivitySnapshot, data.ActivitySnapshotDataDate, data.ActivitySnapshotPath, data.ActivitySnapshotPresent = LoadActivitySnapshot(rulesDir)
	if rulesDir == "" {
		for _, name := range []string{"cn_vuln_db", "malicious_packages", "source_risk_domains", "license_db"} {
			data.FilePresent[name] = false
			data.MissingFiles = append(data.MissingFiles, name)
		}
		return data
	}
	data.CNVulnPath = filepath.Join(rulesDir, "cn_vuln_db.json")
	data.MaliciousPath = filepath.Join(rulesDir, "malicious_packages.json")
	data.SourcePath = filepath.Join(rulesDir, "source_risk_domains.json")
	data.LicensePath = filepath.Join(rulesDir, "license_db.json")

	loaders := []struct {
		key  string
		path string
		out  any
	}{
		{"cn_vuln_db", data.CNVulnPath, &data.CNVuln},
		{"malicious_packages", data.MaliciousPath, &data.Malicious},
		{"source_risk_domains", data.SourcePath, &data.SourceRisk},
		{"license_db", data.LicensePath, &data.LicenseDB},
	}
	for _, l := range loaders {
		ok := loadJSONFile(l.path, l.out)
		data.FilePresent[l.key] = ok
		if !ok {
			data.MissingFiles = append(data.MissingFiles, l.key)
		}
	}
	return data
}

// cnVulnSeverityMap 对齐 CNVulnRule.SEVERITY_MAP。
var cnVulnSeverityMap = map[int]string{1: "critical", 2: "high", 3: "medium", 4: "low", 0: "info"}

// AnalyzeComponent 按 Python 规则优先级（内置 10/20/30/40/45/48/50/55 + 自定义规则 priority）
// 对单组件执行已启用规则。
// allComponents 是项目全部组件（LicenseCompatibilityRule 需要跨组件比对）。
//
// 排序口径与 Python Pipeline 一致：按 priority 升序稳定排序；内置规则先注册，
// 同优先级的自定义规则排在其后（CustomRuleLoader 在默认规则之后注册）。
func (d *RuleData) AnalyzeComponent(comp Component, allComponents []Component, flags RuleFlags) []Finding {
	type ruleStep struct {
		priority int
		run      func() []Finding
	}
	steps := make([]ruleStep, 0, 8+len(d.CustomRules))
	if flags.CNVuln {
		steps = append(steps, ruleStep{10, func() []Finding { return d.analyzeCNVuln(comp) }})
	}
	if flags.Malicious {
		steps = append(steps, ruleStep{20, func() []Finding { return d.analyzeMalicious(comp) }})
	}
	if d.AIMaliciousEnabled {
		key := aiComponentKey(comp.Name, comp.Version)
		steps = append(steps, ruleStep{25, func() []Finding {
			items := d.AIMaliciousFindings[key]
			if len(items) == 0 {
				return nil
			}
			return append([]Finding{}, items...)
		}})
	}
	if flags.SourceRisk {
		steps = append(steps, ruleStep{30, func() []Finding { return d.analyzeSourceRisk(comp) }})
	}
	if flags.Activity {
		steps = append(steps, ruleStep{30, func() []Finding { return d.analyzeActivity(comp) }})
	}
	if flags.VersionPolicy {
		steps = append(steps, ruleStep{40, func() []Finding { return analyzeVersionPolicy(comp) }})
	}
	if flags.Lifecycle {
		steps = append(steps, ruleStep{45, func() []Finding { return AnalyzeComponentLifecycle(comp, d.EOLDB) }})
	}
	if flags.LicenseCompat {
		steps = append(steps, ruleStep{48, func() []Finding { return AnalyzeLicenseCompatibility(comp, allComponents) }})
	}
	if flags.LicenseCheck {
		steps = append(steps, ruleStep{50, func() []Finding { return d.analyzeLicenseCheck(comp) }})
	}
	if flags.ContainerCheck {
		steps = append(steps, ruleStep{55, func() []Finding { return AnalyzeContainerConfig(comp) }})
	}
	for _, rule := range d.CustomRules {
		r := rule
		steps = append(steps, ruleStep{r.Priority, func() []Finding { return r.AnalyzeComponent(comp) }})
	}
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].priority < steps[j].priority })
	findings := []Finding{}
	for _, step := range steps {
		findings = append(findings, step.run()...)
	}
	return findings
}

func (d *RuleData) analyzeCNVuln(comp Component) []Finding {
	// SQLite 优先（对齐 CNVulnRule._load_records）：查询异常才回落 JSON；
	// 查询成功但 0 条不回退（SQLite 是可用的准据库）。
	entries := d.CNVuln
	if d.CNVulnSQLite != "" {
		if rows, err := QueryCNVulnSQLite(d.CNVulnSQLite, comp.Vendor, comp.Name); err == nil {
			entries = rows
		}
	}
	return matchCNVulnEntries(comp, entries)
}

func matchCNVulnEntries(comp Component, entries []cnVulnEntry) []Finding {
	findings := []Finding{}
	for _, entry := range entries {
		if entry.Vendor != "" {
			compVendor := strings.ToLower(comp.Vendor)
			entryVendor := strings.ToLower(entry.Vendor)
			if compVendor != "" && !strings.Contains(entryVendor, compVendor) && !strings.Contains(compVendor, entryVendor) {
				continue
			}
		}
		if entry.Product != "" && entry.Product != comp.Name {
			continue
		}
		if entry.VersionRange == "" {
			continue
		}
		vr, err := ParseVersionRange(entry.VersionRange)
		if err != nil {
			continue
		}
		if !vr.Contains(comp.Version) {
			continue
		}
		severity, ok := cnVulnSeverityMap[entry.SecurityLevelID]
		if !ok {
			severity = "info"
		}
		f := NewFinding()
		f.RuleID = "CN_VULN_001"
		f.RuleName = "国内漏洞库匹配"
		f.Category = "vulnerability"
		f.Severity = severity
		f.Description = fmt.Sprintf("组件 %s (%s) 命中国内漏洞库: %s", comp.Name, comp.Version, entry.Name)
		f.Recommendation = entry.Suggestion
		f.ExtraData = map[string]any{
			"vuln_id":  entry.ID,
			"cve_id":   entry.CveID,
			"cnnvd_id": entry.CnnvdID,
			"cnvd_id":  entry.CnvdID,
		}
		f.ComponentName = comp.Name
		f.ComponentVersion = comp.Version
		findings = append(findings, f)
	}
	return findings
}

func (d *RuleData) analyzeMalicious(comp Component) []Finding {
	findings := []Finding{}
	compLower := strings.ToLower(comp.Name)
	for _, entry := range d.Malicious {
		entryLower := strings.ToLower(entry.Name)
		if compLower == entryLower {
			findings = append(findings, buildMaliciousFinding(comp, entry, "exact"))
			continue
		}
		target := strings.TrimSpace(entry.Target)
		if target == "" {
			continue
		}
		if compLower == strings.ToLower(target) {
			continue
		}
		if fuzzyMatch(comp.Name, entry.Name) {
			findings = append(findings, buildMaliciousFinding(comp, entry, "fuzzy"))
		}
	}
	return findings
}

func buildMaliciousFinding(comp Component, entry maliciousEntry, matchType string) Finding {
	severity := entry.Severity
	if severity == "" {
		severity = "high"
	}
	f := NewFinding()
	f.RuleID = "MALICIOUS_001"
	f.RuleName = "恶意包检测"
	f.Category = "malicious"
	f.Severity = severity
	f.Description = fmt.Sprintf("组件 %s 匹配恶意包黑名单: %s（%s）", comp.Name, entry.Name, entry.Description)
	f.Recommendation = fmt.Sprintf("请确认是否意外引入了恶意包 %s，如确认误报请联系安全团队", entry.Name)
	f.ExtraData = map[string]any{
		"blacklist_name": entry.Name,
		"match_type":     matchType,
		"match_target":   entry.Target,
		"source":         entry.Source,
		"reference":      entry.Reference,
	}
	f.ComponentName = comp.Name
	f.ComponentVersion = comp.Version
	return f
}

func fuzzyMatch(a, b string) bool {
	al := []rune(strings.ToLower(a))
	bl := []rune(strings.ToLower(b))
	minLen := len(al)
	if len(bl) < minLen {
		minLen = len(bl)
	}
	threshold := 2
	if minLen <= 4 {
		threshold = 0
	} else if minLen <= 6 {
		threshold = 1
	}
	return levenshtein(al, bl) <= threshold
}

func levenshtein(a, b []rune) int {
	if len(a) < len(b) {
		a, b = b, a
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i, ca := range a {
		curr := make([]int, len(b)+1)
		curr[0] = i + 1
		for j, cb := range b {
			cost := 1
			if ca == cb {
				cost = 0
			}
			del := prev[j+1] + 1
			ins := curr[j] + 1
			sub := prev[j] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j+1] = m
		}
		prev = curr
	}
	return prev[len(b)]
}

func (d *RuleData) analyzeSourceRisk(comp Component) []Finding {
	findings := []Finding{}
	sourceURL := extractSourceURL(comp)
	if sourceURL == "" {
		f := NewFinding()
		f.RuleID = "SOURCE_RISK_001"
		f.RuleName = "来源风险检测"
		f.Category = "source_risk"
		f.Severity = "info"
		f.Description = fmt.Sprintf("组件 %s 来源未知，建议人工审核", comp.Name)
		f.Recommendation = fmt.Sprintf("请确认组件 %s 的下载来源是否可信", comp.Name)
		f.ExtraData = map[string]any{"source_url": "", "match_domain": "", "match_type": "unknown"}
		f.ComponentName = comp.Name
		f.ComponentVersion = comp.Version
		return append(findings, f)
	}
	for _, entry := range d.SourceRisk {
		if !matchDomain(sourceURL, entry.Domain) {
			continue
		}
		if entry.Type == "safe" {
			continue
		}
		severity := entry.Severity
		if severity == "" {
			severity = "info"
		}
		f := NewFinding()
		f.RuleID = "SOURCE_RISK_001"
		f.RuleName = "来源风险检测"
		f.Category = "source_risk"
		f.Severity = severity
		f.Description = fmt.Sprintf("组件 %s 来源域名 '%s' 匹配风险规则: %s", comp.Name, sourceURL, entry.Description)
		f.Recommendation = fmt.Sprintf("建议从官方源获取组件 %s，当前来源可能存在安全风险", comp.Name)
		f.ExtraData = map[string]any{
			"source_url":   sourceURL,
			"match_domain": entry.Domain,
			"match_type":   entry.Type,
		}
		f.ComponentName = comp.Name
		f.ComponentVersion = comp.Version
		findings = append(findings, f)
	}
	return findings
}

func extractSourceURL(comp Component) string {
	if comp.Purl != "" {
		if _, query, found := strings.Cut(comp.Purl, "?"); found {
			for _, part := range strings.Split(query, "&") {
				key, value, ok := strings.Cut(part, "=")
				if ok && (key == "repository_url" || key == "download_url" || key == "vcs_url") {
					return value
				}
			}
		}
	}
	if comp.RawMetadata != nil {
		for _, key := range []string{"repository_url", "download_url", "source_url", "url"} {
			if v := getStr(comp.RawMetadata, key, ""); v != "" {
				return v
			}
		}
	}
	return ""
}

// fnmatchPython 模拟 Python fnmatch.fnmatch 的通配符语义（* 匹配任意字符含 /）。
func fnmatchPython(name, pattern string) bool {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			end := strings.IndexByte(pattern[i:], ']')
			if end < 0 {
				b.WriteString("\\[")
				continue
			}
			class := pattern[i+1 : i+end]
			b.WriteString("[")
			if strings.HasPrefix(class, "!") {
				b.WriteString("^")
				class = class[1:]
			}
			b.WriteString(class)
			b.WriteString("]")
			i += end
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile("(?s)" + b.String())
	if err != nil {
		return false
	}
	return re.MatchString(name)
}

func matchDomain(url, pattern string) bool {
	domain := strings.ToLower(url)
	for _, prefix := range []string{"https://", "http://", "git://", "ssh://"} {
		if strings.HasPrefix(domain, prefix) {
			domain = domain[len(prefix):]
			break
		}
	}
	if idx := strings.Index(domain, "/"); idx >= 0 {
		domain = domain[:idx]
	}
	if idx := strings.Index(domain, ":"); idx >= 0 {
		domain = domain[:idx]
	}
	patternLower := strings.ToLower(pattern)
	return fnmatchPython(domain, patternLower) || fnmatchPython(strings.ToLower(url), patternLower)
}

var (
	reUnpinnedVersion   = regexp.MustCompile(`\*|(?:^|[.\-])[xX](?:$|[.\-])|[\^~><]|>=|<=|!=|===`)
	rePrereleaseVersion = regexp.MustCompile(`(?i)alpha|beta|rc|snapshot|SNAPSHOT|pre\.|\.pre|dev|test`)
)

func analyzeVersionPolicy(comp Component) []Finding {
	findings := []Finding{}
	version := comp.Version
	if version == "" {
		return findings
	}
	if reUnpinnedVersion.MatchString(version) {
		f := NewFinding()
		f.RuleID = "VERSION_POLICY_001"
		f.RuleName = "版本策略检测"
		f.Category = "version_policy"
		f.Severity = "medium"
		f.Description = fmt.Sprintf("组件 %s 使用了非固定版本 '%s'", comp.Name, version)
		f.Recommendation = "建议锁定具体版本号以避免意外引入不兼容变更或恶意版本"
		f.ExtraData = map[string]any{"policy_type": "unpinned", "version": version}
		f.ComponentName = comp.Name
		f.ComponentVersion = version
		findings = append(findings, f)
	}
	if rePrereleaseVersion.MatchString(version) {
		f := NewFinding()
		f.RuleID = "VERSION_POLICY_001"
		f.RuleName = "版本策略检测"
		f.Category = "version_policy"
		f.Severity = "low"
		f.Description = fmt.Sprintf("组件 %s 使用了预发布版本 '%s'", comp.Name, version)
		f.Recommendation = "建议使用正式发布版本以确保稳定性和安全性"
		f.ExtraData = map[string]any{"policy_type": "prerelease", "version": version}
		f.ComponentName = comp.Name
		f.ComponentVersion = version
		findings = append(findings, f)
	}
	return findings
}

var (
	licenseSeverityMap     = map[string]string{"forbidden": "high", "restrictive": "medium", "permissive": "info"}
	licenseRecommendations = map[string]string{
		"forbidden":   "该许可证禁止用于商业用途，建议替换为其他许可证的替代组件",
		"restrictive": "该许可证要求开源衍生代码，请评估是否与项目许可证兼容",
		"unknown":     "建议咨询法务团队确认许可证合规性",
	}
)

func (d *RuleData) analyzeLicenseCheck(comp Component) []Finding {
	findings := []Finding{}
	spdxID := comp.LicenseSpdxID
	if spdxID == "" {
		f := NewFinding()
		f.RuleID = "LICENSE_CHECK_001"
		f.RuleName = "许可证合规分析"
		f.Category = "license"
		f.Severity = "info"
		f.Description = fmt.Sprintf("组件 %s 未声明许可证信息", comp.Name)
		f.Recommendation = "请确认组件的许可证信息并更新"
		f.ExtraData = map[string]any{
			"spdx_id": "", "license_name": "", "category": "unknown", "restrictions": []any{},
		}
		f.ComponentName = comp.Name
		f.ComponentVersion = comp.Version
		return append(findings, f)
	}
	var info *licenseEntry
	for i := range d.LicenseDB {
		if strings.EqualFold(d.LicenseDB[i].SpdxID, spdxID) {
			info = &d.LicenseDB[i]
			break
		}
	}
	if info == nil {
		f := NewFinding()
		f.RuleID = "LICENSE_CHECK_001"
		f.RuleName = "许可证合规分析"
		f.Category = "license"
		f.Severity = "info"
		f.Description = fmt.Sprintf("组件 %s 使用了未知许可证 '%s'，建议人工审核", comp.Name, spdxID)
		f.Recommendation = licenseRecommendations["unknown"]
		f.ExtraData = map[string]any{
			"spdx_id": spdxID, "license_name": "", "category": "unknown", "restrictions": []any{},
		}
		f.ComponentName = comp.Name
		f.ComponentVersion = comp.Version
		return append(findings, f)
	}
	category := info.Category
	if category == "" {
		category = "unknown"
	}
	if category == "permissive" {
		return findings
	}
	severity, ok := licenseSeverityMap[category]
	if !ok {
		severity = "info"
	}
	restrictions := info.Restrictions
	if restrictions == nil {
		restrictions = []string{}
	}
	desc := fmt.Sprintf("组件 %s 使用了 %s (%s)", comp.Name, info.Name, spdxID)
	switch category {
	case "forbidden":
		desc += "，该许可证禁止用于商业用途"
	case "restrictive":
		restrictionsStr := "需开源衍生代码"
		if len(restrictions) > 0 {
			restrictionsStr = strings.Join(restrictions, "、")
		}
		desc += "，" + restrictionsStr
	default:
		desc += "，类别: " + category
	}
	rec, ok := licenseRecommendations[category]
	if !ok {
		rec = licenseRecommendations["unknown"]
	}
	f := NewFinding()
	f.RuleID = "LICENSE_CHECK_001"
	f.RuleName = "许可证合规分析"
	f.Category = "license"
	f.Severity = severity
	f.Description = desc
	f.Recommendation = rec
	f.ExtraData = map[string]any{
		"spdx_id":      spdxID,
		"license_name": info.Name,
		"category":     category,
		"restrictions": restrictions,
	}
	f.ComponentName = comp.Name
	f.ComponentVersion = comp.Version
	return append(findings, f)
}
