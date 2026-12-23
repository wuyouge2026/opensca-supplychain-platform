package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opensca/go/internal/guard"
)

// Scanner 是 Go 版扫描引擎编排器（对应 Python cli/scan_engine.py::ScanEngine）。
//
// 已接入的引擎：opensca-cli（组件/漏洞）、trivy、semgrep、osv-scanner、zizmor，
// 以及 5 条管线规则（CNVuln/Malicious/SourceRisk/VersionPolicy/LicenseCheck）。
// 未迁入的阶段在配置后被请求时如实标记 ran=false + 原因，绝不伪造「0 发现」。
type Scanner struct {
	Config Config
}

// Config 是扫描配置（对应 Python ScanEngine.__init__ 的常用参数子集）。
type Config struct {
	ProjectPath    string
	ProjectName    string // 可选：覆盖报告 project_name（默认与 Python 一致取 "project" 或 raw project_path 的 stem）
	ScanScope      string // all | direct_only（direct_only 依据 Trivy CycloneDX 依赖图裁剪）
	ReportTemplate string // default | evaluation（传给 opensca-doc HTML/PDF 渲染器）
	OutputDir      string
	Formats     []string // 支持 "json"（默认）与 "cyclonedx"

	OpenSCABin     string
	OpenSCAConfig  string
	OpenSCATimeout time.Duration

	TrivyBin string
	Trivy    TrivyOptions

	SemgrepBin string
	Semgrep    SemgrepOptions

	OSVBin string
	OSV    OSVOptions

	// DepReach 由 opensca-ai sidecar 适配（Phase 3c）：由 ScanRunner 注入；nil 时如实跳过。
	DepReachScan func(ctx context.Context, projectPath, depreachPath string) (items []map[string]any, skipReason string, err error)
	DepreachPath string
	// CustomRulesPath 是自定义规则目录（YAML/JSON）；空 = 不加载。
	CustomRulesPath string
	// 未迁入引擎的配置项：只要被配置/启用，就如实上报 ran=false + 原因。
	JellyBin              string
	DastURL               string
	DastPath              string
	DastTemplatesDir      string
	DastScan              func(ctx context.Context, targetURL, toolPath, templatesDir string) ([]map[string]any, error)
	AllowedOutboundHosts  []string
	EnableIast            bool
	IastPath              string
	IastReportPath        string
	EnableFuzzing         bool
	FuzzingPath           string
	FuzzingCorpusPath     string
	EnableCodeClone       bool
	FingerprintDBPath     string
	EnableSecretScan      bool
	EnableProvenanceCheck bool
	EnableMisconfigCheck  bool
	EnableCicdCheck       bool
	ZizmorBin             string
	EnableContainerCheck  bool
	EnableLifecycleCheck  bool
	EnableActivityCheck   bool
	// EnableCompliance 对应 enable_compliance：报告 compliance_results（等保 2.0 等基线）。
	EnableCompliance bool
	// EnableSummary 对应 enable_summary：报告 executive_summary（模板摘要）。
	EnableSummary bool

	// 扫描期 AI 能力（Phase 3d）：由 ScanRunner 经 opensca-ai sidecar 注入。
	// 适配器为 nil 时如实降级（不伪造 AI 结论，也不使整次扫描失败）。
	EnableAI         bool
	AIModelPath      string
	AIThreshold      float64
	EnableLLM        bool
	LLMAPIKey        string
	LLMEndpoint      string
	AIMaliciousScan  func(ctx context.Context, components []Component, modelPath string, threshold float64) ([]Finding, map[string]any, string, error)
	VersionRangeScan func(ctx context.Context, items []VersionRangeItem, enableLLM bool, llmAPIKey, llmEndpoint string) ([]VersionRangeResult, string, error)

	RulesDir     string
	RuleFlags    RuleFlags
	HasRuleFlags bool // false 时使用 DefaultRuleFlags()
	// CNVulnDB 是显式指定的国内漏洞库 SQLite 路径（可空：再查 env/rules_dir）。
	CNVulnDB string
	// JellyVulnsPath 是 Jelly 漏洞模式文件路径（可空：使用 <rules_dir>/jelly-vulnerabilities.json）。
	JellyVulnsPath string

	EnabledEngines []string // nil = 全部启用
	DedupStrategy  string   // "" / standard / aggressive / minimal / none
	WeightsPath    string
	// VEXDocument 是 CycloneDX-VEX / OpenVEX 的 JSON 字符串或文件路径（空 = 不应用）。
	VEXDocument string
	Now         func() time.Time
	Progress    func(percent int, message string)
}

// 降级记录（对齐 core/scan_degradations.py 的单次扫描局部实现）。
type degradation struct {
	Engine   string
	Reason   string
	Detail   string
	Severity string
}

func (s *Scanner) applyScanScope(st *scanState, result *OpenSCAResult, dependencyDoc map[string]any) {
	if strings.ToLower(strings.TrimSpace(s.Config.ScanScope)) != "direct_only" {
		return
	}
	direct := DirectDependencyRefs(dependencyDoc)
	if len(direct) == 0 {
		st.recordDegradation("scan_scope", "无法确定直接依赖，已回退全量扫描",
			"direct_only 需要 Trivy CycloneDX 依赖图的根节点与 dependencies", "warning")
		return
	}
	keep := make(map[string]bool, len(direct))
	for key := range direct {
		keep[strings.ToLower(strings.TrimSpace(key))] = true
	}
	filtered := make([]Component, 0, len(result.Components))
	for _, comp := range result.Components {
		key := strings.ToLower(strings.TrimSpace(comp.Name + "@" + comp.Version))
		if keep[key] {
			filtered = append(filtered, comp)
		}
	}
	if len(filtered) == 0 || len(filtered) == len(result.Components) && len(result.Components) > 0 && len(direct) > 0 && !anyComponentMatched(result.Components, keep) {
		st.recordDegradation("scan_scope", "未匹配到直接依赖，已回退全量扫描",
			"direct_only 依赖图键与组件名称未对齐", "warning")
		return
	}
	excluded := make(map[string]bool)
	for _, comp := range result.Components {
		key := strings.ToLower(strings.TrimSpace(comp.Name + "@" + comp.Version))
		if !keep[key] {
			excluded[strings.ToLower(strings.TrimSpace(comp.Name))] = true
		}
	}
	st.directOnlyExcluded = excluded
	result.Components = filtered
}

func filterFindingsForDirectOnly(findings []Finding, excluded map[string]bool) []Finding {
	if len(excluded) == 0 {
		return findings
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if excluded[strings.ToLower(strings.TrimSpace(f.ComponentName))] {
			continue
		}
		out = append(out, f)
	}
	return out
}

func anyComponentMatched(components []Component, keep map[string]bool) bool {
	for _, comp := range components {
		if keep[strings.ToLower(strings.TrimSpace(comp.Name+"@"+comp.Version))] {
			return true
		}
	}
	return false
}

func (s *Scanner) reportProgress(percent int, msg string) {
	if s.Config.Progress == nil {
		return
	}
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	s.Config.Progress(percent, msg)
}

type scanState struct {
	cfg              *Config
	calc             *ScoreCalculator
	ruleData         *RuleData
	allFindings      []Finding
	components       []EnhancedComponent
	projectPath      string
	degradations     []degradation
	licenseStats     LicenseResolveStats
	now              time.Time
	aiDetectorStatus map[string]any
	// direct_only 扫描时被裁掉的组件（小写名称）；外部引擎产生的同名组件 finding 也需过滤，
	// 否则 BackfillComponentsFromFindings 会把删掉的组件重新加回来。
	directOnlyExcluded map[string]bool
}

func (st *scanState) recordDegradation(engine, reason, detail, severity string) {
	if severity == "" {
		severity = "warning"
	}
	if len(detail) > 300 {
		detail = truncateRunes(detail, 300)
	}
	for _, item := range st.degradations {
		if item.Engine == engine && item.Reason == reason {
			return
		}
	}
	st.degradations = append(st.degradations, degradation{Engine: engine, Reason: reason, Detail: detail, Severity: severity})
}

func (c *Config) engineEnabled(name string) bool {
	if c.EnabledEngines == nil {
		return true
	}
	for _, e := range c.EnabledEngines {
		if e == name {
			return true
		}
	}
	return false
}

func (c *Config) ruleFlags() RuleFlags {
	var flags RuleFlags
	if c.HasRuleFlags {
		flags = c.RuleFlags
	} else {
		flags = DefaultRuleFlags()
	}
	// 对齐 Python ScanEngine._create_pipeline：enable_license_compat 恒为 True；
	// enable_container_check 直接决定容器规则是否注册。
	flags.LicenseCompat = true
	flags.ContainerCheck = c.EnableContainerCheck
	flags.Lifecycle = c.EnableLifecycleCheck
	flags.Activity = c.EnableActivityCheck
	return flags
}

func binaryAvailable(ctx context.Context, bin string, args ...string) bool {
	if strings.TrimSpace(bin) == "" {
		return false
	}
	_, _, code, err := execTool(ctx, 10*time.Second, bin, args)
	return err == nil && code == 0
}

func resolveBinary(configured, defaultName string) string {
	name := strings.TrimSpace(configured)
	if name == "" {
		name = defaultName
	}
	if info, err := os.Stat(name); err == nil && !info.IsDir() {
		return name
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// 引擎阶段定义。
type engineStage struct {
	name      string
	shouldRun func(st *scanState) bool
	// scan 返回 (结果, 跳过原因)；跳过原因非空表示 ran=false。
	scan func(ctx context.Context, st *scanState) (any, string)
	// merge 把结果并入 st；返回 nil 表示成功，非 nil 表示合并异常原因。
	merge func(st *scanState, results any) error
	// coverageFindings 可选：覆盖摘要中的命中数（默认用合并前后 len(all_findings) 增量）。
	coverageFindings func(st *scanState) int
	// coverageNote 可选：覆盖摘要 note。
	coverageNote func(st *scanState, results any) string
}

// Run 执行完整扫描并返回 Report（对齐 ScanEngine.run）。
func (s *Scanner) Run(ctx context.Context) (*Report, error) {
	cfg := &s.Config
	if strings.TrimSpace(cfg.ProjectPath) == "" {
		return nil, fmt.Errorf("项目路径不能为空")
	}
	info, err := os.Stat(cfg.ProjectPath)
	if err != nil {
		return nil, fmt.Errorf("项目路径不存在: %s", cfg.ProjectPath)
	}
	_ = info
	if cfg.OutputDir == "" {
		return nil, fmt.Errorf("输出目录不能为空")
	}
	formats := cfg.Formats
	if len(formats) == 0 {
		formats = []string{"json"}
	}
	if err := os.MkdirAll(cfg.OutputDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建输出目录失败: %w", err)
	}
	now := time.Now()
	if cfg.Now != nil {
		now = cfg.Now()
	}
	flags := cfg.ruleFlags()
	calc := NewScoreCalculator(cfg.WeightsPath)
	ruleData := LoadRuleData(cfg.RulesDir)
	// 自定义规则目录（Phase 3c：YAML/JSON，按 priority 与内置规则合并排序执行）。
	ruleData.CustomRules = LoadCustomRules(cfg.CustomRulesPath)
	// 国内漏洞库 SQLite 优先（显式/环境变量/rules_dir 下的 vulndb.sqlite），不可用则 JSON 兜底。
	ruleData.CNVulnSQLite = ResolveCNVulnSQLite(cfg.CNVulnDB, cfg.RulesDir)
	if ruleData.CNVulnSQLite != "" {
		ruleData.CNVulnSQLiteRecords = CountCNVulnSQLite(ruleData.CNVulnSQLite)
	}
	st := &scanState{
		cfg:         cfg,
		calc:        calc,
		ruleData:    ruleData,
		projectPath: cfg.ProjectPath,
		now:         now,
	}

	s.reportProgress(15, "正在解析项目依赖…")

	// 1. OpenSCA CLI（可选）：解析组件与漏洞；失败如实降级，不回落 demo 数据。
	openscaResult := OpenSCAResult{Components: []Component{}, Vulnerabilities: []Vulnerability{}, RawJSON: map[string]any{}}
	if strings.TrimSpace(cfg.OpenSCABin) != "" {
		res, err := RunOpenSCACLI(ctx, cfg.ProjectPath, OpenSCACLIOptions{
			Bin: cfg.OpenSCABin, ConfigPath: cfg.OpenSCAConfig, Timeout: cfg.OpenSCATimeout,
		})
		if err != nil {
			st.recordDegradation("opensca", "核心 SCA CLI 未返回有效结果，组件清单可能不完整", err.Error(), "error")
		} else {
			openscaResult = res
		}
	}

	// 2. 依赖文档（trivy cyclonedx）：规则前组件注入 + SBOM 依赖边。
	dependencyDoc := map[string]any{}
	if strings.TrimSpace(cfg.TrivyBin) != "" && binaryAvailable(ctx, cfg.TrivyBin, "--version") {
		if doc := RunTrivyDependencyDocument(ctx, cfg.TrivyBin, cfg.ProjectPath, cfg.Trivy.Offline, cfg.Trivy.CacheDir, cfg.Trivy.Timeout); doc != nil {
			dependencyDoc = doc
		} else {
			st.recordDegradation("trivy", "依赖解析无输出，依赖清单可能不完整", "trivy fs --format cyclonedx 无有效输出", "warning")
		}
	}
	if len(dependencyDoc) > 0 {
		existing := map[string]bool{}
		for _, c := range openscaResult.Components {
			existing[strings.ToLower(strings.TrimSpace(c.Name))+"\x00"+strings.TrimSpace(c.Version)] = true
		}
		for _, comp := range ComponentsFromDependencyDocument(dependencyDoc) {
			key := strings.ToLower(comp.Name) + "\x00" + strings.TrimSpace(comp.Version)
			if existing[key] {
				continue
			}
			existing[key] = true
			openscaResult.Components = append(openscaResult.Components, comp)
		}
	}

	// 2a. 扫描范围：direct_only 以 Trivy CycloneDX 依赖图的根直接依赖裁剪；
	// 无法确定直接依赖时回退全量并登记降级，绝不静默改变口径。
	s.applyScanScope(st, &openscaResult, dependencyDoc)

	// 2b. 许可证前置补全（离线快照 → 本地 LICENSE → 注册表；规则前生效，与 Python 一致）。
	// 离线且未配置内网镜像时跳过注册表并登记降级，避免“未声明许可证”被读成“没风险”。
	licenseResolver := NewLicenseResolverFromEnv()
	st.licenseStats = licenseResolver.ResolveComponents(openscaResult.Components, cfg.ProjectPath)
	if st.licenseStats.SkippedOffline > 0 {
		st.recordDegradation("license",
			fmt.Sprintf("离线模式跳过包注册表许可证查询：%d 个组件", st.licenseStats.SkippedOffline),
			"可提供 license-snapshot.json 或配置内网镜像", "warning")
	}

	// 2c. 版本区间抽取（opensca-ai sidecar：正则优先，低置信度且启用 LLM 时回退 LLMExtractor）。
	// 对应 Python scan_engine 中 pipeline.run 之后的 VersionRangeExtractor + LLMExtractor 段。
	openscaResult.Vulnerabilities = st.extractVersionRanges(ctx, openscaResult.Vulnerabilities)

	// 2d. AI 恶意包检测（opensca-ai sidecar，优先级 25）：先批量推理，再在规则步骤中按
	// 优先级 25 汇入规则输出（对应 Python AIMaliciousRule，位于 MaliciousRule 与 SourceRiskRule 之间）。
	if cfg.EnableAI {
		if cfg.AIMaliciousScan == nil {
			reason := "AI 恶意包检测适配器未配置（需 opensca-ai sidecar，OPENSCA_AI_URL）"
			st.recordDegradation("ai_malicious", "AI 恶意包检测未执行", reason, "warning")
			st.aiDetectorStatus = unavailableAIDetectorStatus(cfg.AIModelPath, cfg.AIThreshold, reason)
		} else {
			findings, status, skip, err := cfg.AIMaliciousScan(ctx, openscaResult.Components, cfg.AIModelPath, cfg.AIThreshold)
			if err != nil {
				st.recordDegradation("ai_malicious", "AI 恶意包检测失败，本次结果不含 AI 恶意包结论", err.Error(), "warning")
				st.aiDetectorStatus = unavailableAIDetectorStatus(cfg.AIModelPath, cfg.AIThreshold, "AI 恶意包检测失败: "+err.Error())
			} else if skip != "" {
				st.recordDegradation("ai_malicious", "AI 恶意包检测未完成", skip, "warning")
				st.aiDetectorStatus = unavailableAIDetectorStatus(cfg.AIModelPath, cfg.AIThreshold, skip)
			} else {
				byComp := map[string][]Finding{}
				for _, f := range findings {
					byComp[aiComponentKey(f.ComponentName, f.ComponentVersion)] = append(byComp[aiComponentKey(f.ComponentName, f.ComponentVersion)], f)
				}
				ruleData.AIMaliciousEnabled = true
				ruleData.AIMaliciousFindings = byComp
				if status != nil {
					st.aiDetectorStatus = status
				} else {
					st.aiDetectorStatus = unavailableAIDetectorStatus(cfg.AIModelPath, cfg.AIThreshold, "sidecar 未返回检测器状态")
				}
			}
		}
	}

	// 3. 管线规则（逐组件、按固定顺序）。
	componentVulns := map[string][]Vulnerability{}
	for _, vuln := range openscaResult.Vulnerabilities {
		if vuln.ComponentName != "" {
			componentVulns[vuln.ComponentName] = append(componentVulns[vuln.ComponentName], vuln)
		}
	}
	for _, component := range openscaResult.Components {
		ruleFindings := ruleData.AnalyzeComponent(component, openscaResult.Components, flags)
		openSCAFindings := FindingsFromOpenSCAVulnerabilities(componentVulns[component.Name])
		compFindings := make([]Finding, 0, len(ruleFindings)+len(openSCAFindings))
		compFindings = append(compFindings, ruleFindings...)
		compFindings = append(compFindings, openSCAFindings...)
		vulns := append([]Vulnerability{}, componentVulns[component.Name]...)
		// 规则类漏洞（CN_VULN 等）补入 MatchedVulnerabilities；OpenSCA 原始漏洞已在
		// componentVulns 中，不重复转换。
		for _, f := range ruleFindings {
			if f.Category == "vulnerability" {
				vulns = append(vulns, vulnerabilityFromFinding(f))
			}
		}
		st.allFindings = append(st.allFindings, compFindings...)
		score := calc.ComponentScore(compFindings)
		ec := EnhancedComponent{
			Component:              component,
			MatchedVulnerabilities: vulns,
			Findings:               append([]Finding{}, compFindings...),
			RiskScore:              score,
			RiskLevel:              SeverityLabel(score),
			SuggestedFix:           map[string]any{},
		}
		if len(vulns) > 0 {
			refs := make([]FixVulnRef, 0, len(vulns))
			for _, v := range vulns {
				id := v.CveID
				if id == "" {
					id = v.ID
				}
				refs = append(refs, FixVulnRef{AffectedVersion: v.AffectedVersion, CveID: id})
			}
			ec.SuggestedFix = SuggestForComponent(ec.Component.Name, ec.Component.Version, refs)
		}
		st.components = append(st.components, ec)
	}

	// 4. 外部引擎阶段（按 Python build_default_stages 的注册顺序）。
	engineSummary := s.runStages(ctx, st)

	if len(st.directOnlyExcluded) > 0 {
		st.allFindings = filterFindingsForDirectOnly(st.allFindings, st.directOnlyExcluded)
	}

	// 4a. Finding 去重（受 DedupStrategy 控制，默认 standard）。
	strategy := cfg.DedupStrategy
	if strategy == "" {
		strategy = "standard"
	}
	if strategy != "none" {
		componentKeys := map[string]bool{}
		for _, ec := range st.components {
			for _, f := range ec.Findings {
				componentKeys[f.RuleID+"\x00"+f.ComponentName+"\x00"+f.ComponentVersion] = true
			}
		}
		projectLevel := []Finding{}
		for _, f := range st.allFindings {
			if !componentKeys[f.RuleID+"\x00"+f.ComponentName+"\x00"+f.ComponentVersion] {
				projectLevel = append(projectLevel, f)
			}
		}
		for i := range st.components {
			st.components[i].Findings = DeduplicateFindings(st.components[i].Findings, strategy)
		}
		rebuilt := []Finding{}
		for _, ec := range st.components {
			rebuilt = append(rebuilt, ec.Findings...)
		}
		rebuilt = append(rebuilt, DeduplicateFindings(projectLevel, strategy)...)
		st.allFindings = rebuilt
	} else {
		// strategy=none：Python 保持原列表；Go 仍重建成 组件发现 + 项目级发现 的引用一致性。
	}

	// 4b-2. 组件清单反推：用 SCA 引擎结果补齐缺失组件。
	st.components = BackfillComponentsFromFindings(st.components, st.allFindings)

	// 4b-2b. 严重程度归一（同时作用于组件发现与全局发现）。
	for i := range st.allFindings {
		st.allFindings[i].Severity = NormalizeSeverity(st.allFindings[i].Severity)
	}
	for i := range st.components {
		for j := range st.components[i].Findings {
			st.components[i].Findings[j].Severity = NormalizeSeverity(st.components[i].Findings[j].Severity)
		}
	}

	// 4b-3. 许可证补全（本地 LICENSE / 快照 / 注册表；前一步已补全的组件不重复）。
	licenseResolver.ResolveEnhancedComponents(st.components, cfg.ProjectPath)

	// 4b-4. VEX 消费：把声明为「不受影响/已修复」的发现标记掉（不计入评分）。
	if strings.TrimSpace(cfg.VEXDocument) != "" {
		if vexIndex, err := LoadVEX(cfg.VEXDocument); err != nil {
			st.recordDegradation("vex", "VEX 文档加载失败，本次未应用 VEX 声明", err.Error(), "warning")
		} else if len(vexIndex) > 0 {
			ApplyVEXToFindings(st.allFindings, vexIndex)
			// Python 中 all_findings 与 ec.findings 共享同一对象；Go 切片元素是值拷贝，
			// 需要同步应用到组件发现列表。
			for i := range st.components {
				ApplyVEXToFindings(st.components[i].Findings, vexIndex)
			}
		}
	}

	// 4c. 重新计算组件风险分。
	for i := range st.components {
		score := calc.ComponentScore(st.components[i].Findings)
		st.components[i].RiskScore = score
		st.components[i].RiskLevel = SeverityLabel(score)
	}

	// 4d. 项目综合分 / 4e. 维度分。
	overallScore, overallLevel := calc.ProjectScore(st.components)
	dimensionScores := calc.DimensionScores(st.allFindings)

	s.reportProgress(88, "引擎执行完成，正在计算评分与生成报告…")

	// 5. 构建 Report。
	projectName := cfg.ProjectName
	if projectName == "" {
		rawProjectPath := getStr(openscaResult.RawJSON, "project_path", "")
		if rawProjectPath != "" {
			projectName = filePathStem(rawProjectPath)
		} else {
			projectName = "project"
		}
	}
	scanTime := now.Format("2006-01-02T15:04:05.000000")
	if t := rawScanTime(openscaResult.RawJSON); t != "" {
		scanTime = t
	}
	toolName := openscaResult.ToolName
	if toolName == "" {
		toolName = "OpenSCA Scanner"
	}
	engineVersion := openscaResult.ToolVersion
	if engineVersion == "" {
		engineVersion = "1.0.0"
	}
	sbomEntries := make([]SBOMEntry, 0, len(st.components))
	vulnerableComponents := 0
	for _, ec := range st.components {
		paths := ec.Component.Paths
		if paths == nil {
			paths = []string{}
		}
		sbomEntries = append(sbomEntries, SBOMEntry{
			Name:          ec.Component.Name,
			Vendor:        ec.Component.Vendor,
			Version:       ec.Component.Version,
			LicenseName:   ec.Component.LicenseName,
			LicenseSpdxID: ec.Component.LicenseSpdxID,
			Purl:          ec.Component.Purl,
			Paths:         paths,
		})
		hasVuln := len(ec.MatchedVulnerabilities) > 0
		if !hasVuln {
			for _, f := range ec.Findings {
				if f.Category == "vulnerability" {
					hasVuln = true
					break
				}
			}
		}
		if hasVuln {
			vulnerableComponents++
		}
	}
	report := &Report{
		ProjectName:          projectName,
		ScanTime:             scanTime,
		EngineVersion:        engineVersion,
		TotalComponents:      len(st.components),
		VulnerableComponents: vulnerableComponents,
		OverallScore:         overallScore,
		OverallLevel:         overallLevel,
		DimensionScores:      dimensionScores,
		EnhancedComponents:   st.components,
		AllFindings:          st.allFindings,
		SBOMEntries:          sbomEntries,
		ToolName:             toolName,
		ToolVersion:          engineVersion,
		DetectorStatus:       buildDetectorStatus(st),
		EngineCoverage:       engineSummary,
	}

	// 5a. 执行摘要（模板路径；对应 Python RiskSummarizer.generate_executive_summary）。
	if cfg.EnableSummary {
		report.ExecutiveSummary = GenerateExecutiveSummary(report, 3)
	}

	// 5b. 合规检查（等保 2.0 等基线；对应 Python ComplianceChecker.check）。
	if cfg.EnableCompliance {
		report.ComplianceResults = CheckCompliance(st.allFindings, "")
	}

	// 6. 渲染报告（json）。
	stem := filePathStem(cfg.ProjectPath)
	if stem == "" {
		stem = "report"
	}
	for _, format := range formats {
		f := strings.ToLower(strings.TrimSpace(format))
		switch f {
		case "json":
			data, err := MarshalIndentNoEscape(RenderReportJSON(report))
			if err != nil {
				return nil, fmt.Errorf("渲染 JSON 报告失败: %w", err)
			}
			if err := os.WriteFile(filepath.Join(cfg.OutputDir, stem+"_json.json"), data, 0o644); err != nil {
				return nil, fmt.Errorf("写入 JSON 报告失败: %w", err)
			}
		case "cyclonedx":
			sbomNow := time.Now()
			if cfg.Now != nil {
				sbomNow = cfg.Now()
			}
			sbom := GenerateCycloneDXSBOM(report.ProjectName, st.components, &openscaResult, dependencyDoc, sbomNow)
			data, err := MarshalIndentNoEscape(sbom)
			if err != nil {
				return nil, fmt.Errorf("渲染 SBOM 失败: %w", err)
			}
			if err := os.WriteFile(filepath.Join(cfg.OutputDir, stem+"_sbom.json"), data, 0o644); err != nil {
				return nil, fmt.Errorf("写入 SBOM 失败: %w", err)
			}
		default:
			// 与 Python 一致：不支持的格式只告警，不失败。
		}
	}
	s.reportProgress(96, "报告渲染完成，正在归档产物…")
	return report, nil
}

func vulnerabilityFromFinding(f Finding) Vulnerability {
	id := getStr(f.ExtraData, "vuln_id", f.RuleID)
	return Vulnerability{
		ID:              id,
		CveID:           getStr(f.ExtraData, "cve_id", ""),
		CnnvdID:         getStr(f.ExtraData, "cnnvd_id", ""),
		CnvdID:          getStr(f.ExtraData, "cnvd_id", ""),
		Name:            f.Description,
		Description:     f.Description,
		Suggestion:      f.Recommendation,
		Source:          f.Category,
		AffectedVersion: "",
	}
}

func filePathStem(p string) string {
	base := pyBasename(p) // handles / and \
	if idx := strings.LastIndex(base, "."); idx > 0 {
		return base[:idx]
	}
	return base
}

func rawScanTime(raw map[string]any) string {
	info, _ := raw["info"].(map[string]any)
	timeStr := getStr(info, "time", "")
	if timeStr == "" {
		return ""
	}
	layouts := []string{
		"2006-01-02T15:04:05", "2006-01-02T15:04:05Z", "2006-01-02T15:04:0507:00",
		"2006-01-02 15:04:05", "2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, timeStr); err == nil {
			return t.Format("2006-01-02T15:04:05")
		}
	}
	return ""
}

func buildDetectorStatus(st *scanState) map[string]any {
	readiness := map[string]any{}
	addFile := func(key, path string, present bool, records int) {
		entry := map[string]any{
			"path":      path,
			"present":   false,
			"sizeBytes": 0,
			"mtime":     "",
		}
		if present && path != "" {
			if info, err := os.Stat(path); err == nil {
				entry["present"] = true
				entry["sizeBytes"] = info.Size()
				entry["mtime"] = info.ModTime().UTC().Format("2006-01-02T15:04:05.999999+00:00")
			}
		}
		if records >= 0 && present {
			entry["records"] = records
			if info, err := os.Stat(path); err == nil {
				entry["updated_at"] = info.ModTime().UTC().Format("2006-01-02")
			} else {
				entry["updated_at"] = ""
			}
		}
		readiness[key] = entry
	}
	d := st.ruleData
	addFile("cn_vuln_db", d.CNVulnPath, d.FilePresent["cn_vuln_db"], len(d.CNVuln))
	addFile("malicious_packages", d.MaliciousPath, d.FilePresent["malicious_packages"], -1)
	addFile("source_risk_domains", d.SourcePath, d.FilePresent["source_risk_domains"], -1)
	addFile("license_db", d.LicensePath, d.FilePresent["license_db"], -1)
	if d.CNVulnSQLite != "" {
		addFile("cn_vuln_sqlite", d.CNVulnSQLite, true, d.CNVulnSQLiteRecords)
	}
	if st.cfg.ruleFlags().Activity {
		addFile("activity_snapshot", d.ActivitySnapshotPath, d.ActivitySnapshotPresent, len(d.ActivitySnapshot))
	}

	degs := make([]map[string]any, 0, len(st.degradations))
	for _, d := range st.degradations {
		degs = append(degs, map[string]any{
			"engine": d.Engine, "reason": d.Reason, "detail": d.Detail, "severity": d.Severity,
		})
	}
	result := map[string]any{
		"dataReadiness": readiness,
		"degradations":  degs,
		"licenseStats": map[string]any{
			"resolved":           st.licenseStats.Resolved,
			"skipped_due_to_cap": st.licenseStats.SkippedDueToCap,
			"skipped_offline":    st.licenseStats.SkippedOffline,
		},
	}
	if st.aiDetectorStatus != nil {
		result["AI_MALICIOUS"] = st.aiDetectorStatus
	}
	return result
}

// runStages 按注册顺序执行各引擎阶段并产出 engine_coverage（对齐 Python run_stages 的摘要语义）。
func (s *Scanner) runStages(ctx context.Context, st *scanState) []StageSummary {
	stages := s.buildStages()
	summary := make([]StageSummary, 0, len(stages))
	active := make([]*engineStage, 0, len(stages))
	for _, stage := range stages {
		if !stage.shouldRun(st) {
			summary = append(summary, StageSummary{Stage: stage.name, Ran: false, Findings: 0, Error: "未启用"})
			continue
		}
		active = append(active, stage)
	}
	type stageResult struct {
		result   any
		skip     string
		err      string
		degraded bool
	}
	results := map[string]stageResult{}
	total := len(active)
	if total == 0 {
		return summary
	}
	done := 0
	for _, stage := range active {
		degradationsBefore := len(st.degradations)
		res, skip := stage.scan(ctx, st)
		results[stage.name] = stageResult{result: res, skip: skip, degraded: len(st.degradations) > degradationsBefore}
		done++
		// 与 Python 一致：40 + floor(40 * done / total)
		s.reportProgress(40+(40*done)/total, stage.name+" 完成")
	}
	for _, stage := range active {
		r := results[stage.name]
		if r.skip != "" {
			summary = append(summary, StageSummary{Stage: stage.name, Ran: false, Degraded: true, Findings: 0, Error: r.skip})
			continue
		}
		before := len(st.allFindings)
		if stage.merge != nil {
			if err := stage.merge(st, r.result); err != nil {
				summary = append(summary, StageSummary{Stage: stage.name, Ran: false, Degraded: true, Findings: 0, Error: "合并异常: " + err.Error()})
				continue
			}
		}
		added := len(st.allFindings) - before
		if stage.coverageFindings != nil {
			if counted := stage.coverageFindings(st); counted >= 0 {
				added = counted
			}
		}
		entry := StageSummary{Stage: stage.name, Ran: true, Degraded: r.degraded, Findings: added, Error: ""}
		if stage.coverageNote != nil {
			entry.Note = stage.coverageNote(st, r.result)
		}
		if entry.Degraded && entry.Note == "" {
			entry.Note = "存在降级，详见 detector_status.degradations"
		}
		summary = append(summary, entry)
	}
	return summary
}

func (s *Scanner) buildStages() []*engineStage {
	cfg := &s.Config
	flags := cfg.ruleFlags()
	return []*engineStage{
		{ // 1. DAST 预检
			name: "dast_precheck",
			shouldRun: func(st *scanState) bool {
				return cfg.DastURL != "" || cfg.DastPath != ""
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if cfg.DastURL == "" && cfg.DastPath != "" {
					st.recordDegradation("dast", "DAST 仅提供了工具路径、未提供目标 URL，本次未执行", "dast_url=(empty)", "warning")
				}
				return nil, ""
			},
			merge: func(st *scanState, results any) error { return nil },
		},
		{ // 2. trivy
			name: "trivy",
			shouldRun: func(st *scanState) bool {
				return cfg.TrivyBin != "" && cfg.engineEnabled("trivy")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if !binaryAvailable(ctx, cfg.TrivyBin, "--version") {
					return nil, "Trivy CLI 不可用: " + cfg.TrivyBin
				}
				items, err := RunTrivy(ctx, cfg.TrivyBin, cfg.ProjectPath, cfg.Trivy)
				if err != nil && !cfg.Trivy.Offline {
					// 联网更新 DB 失败（内网/镜像源不可达）时回退本地缓存离线扫描，并在降级记录中明示。
					offlineOpts := cfg.Trivy
					offlineOpts.Offline = true
					if offlineItems, offlineErr := RunTrivy(ctx, cfg.TrivyBin, cfg.ProjectPath, offlineOpts); offlineErr == nil {
						st.recordDegradation("trivy", "Trivy 联网更新失败，已使用本地缓存离线扫描", err.Error(), "warning")
						return offlineItems, ""
					}
				}
				if err != nil {
					return nil, "Trivy 扫描失败: " + err.Error()
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				findings := MergeToFindingsTrivy(items, st.calc)
				st.allFindings = append(st.allFindings, findings...)
				byPkg := map[string][]Finding{}
				for _, f := range findings {
					byPkg[f.ComponentName] = append(byPkg[f.ComponentName], f)
				}
				for i := range st.components {
					if list, ok := byPkg[st.components[i].Component.Name]; ok {
						st.components[i].Findings = append(st.components[i].Findings, list...)
					}
				}
				return nil
			},
		},
		{ // 3. semgrep
			name: "semgrep",
			shouldRun: func(st *scanState) bool {
				return cfg.SemgrepBin != "" && cfg.engineEnabled("semgrep")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if !binaryAvailable(ctx, cfg.SemgrepBin, "--version") {
					return nil, "Semgrep CLI 不可用: " + cfg.SemgrepBin
				}
				items, err := RunSemgrep(ctx, cfg.SemgrepBin, cfg.ProjectPath, cfg.Semgrep)
				if err != nil {
					return nil, "Semgrep 扫描失败: " + err.Error()
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				findings := MergeToFindingsSemgrep(items, st.calc)
				st.allFindings = append(st.allFindings, findings...)
				byFile := map[string][]Finding{}
				for _, f := range findings {
					fp := getStr(f.ExtraData, "file_path", "")
					byFile[fp] = append(byFile[fp], f)
				}
				for i := range st.components {
					for _, compPath := range st.components[i].Component.Paths {
						normPath := filepath.Clean(compPath)
						if list, ok := byFile[normPath]; ok {
							st.components[i].Findings = append(st.components[i].Findings, list...)
							break
						}
					}
				}
				return nil
			},
		},
		{ // 4. depreach（opensca-ai sidecar 适配，Phase 3c）
			name: "depreach",
			shouldRun: func(st *scanState) bool {
				return cfg.DepreachPath != "" && cfg.engineEnabled("depreach")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if cfg.DepReachScan == nil {
					return nil, "DepReach 适配器未配置（需 opensca-ai sidecar，OPENSCA_AI_URL）"
				}
				items, skip, err := cfg.DepReachScan(ctx, cfg.ProjectPath, cfg.DepreachPath)
				if err != nil {
					st.recordDegradation("depreach", "DepReach 可达性分析失败，本次结果不含可达性数据", err.Error(), "warning")
					return nil, "DepReach 扫描失败: " + err.Error()
				}
				if skip != "" {
					st.recordDegradation("depreach", "DepReach 可达性分析未能完成，本次结果不含可达性数据", skip, "warning")
					return nil, skip
				}
				if items == nil {
					items = []map[string]any{}
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				findings := MergeToFindingsDepreach(items, st.calc)
				st.allFindings = append(st.allFindings, findings...)
				// 与 Python DepreachStage.merge 一致：按组件名挂到 EnhancedComponent.Findings，
				// 使标准去重可与 trivy/osv 的同 CVE 发现合并（保留 reachability），且组件级列表可见。
				byPkg := map[string][]Finding{}
				for _, f := range findings {
					byPkg[f.ComponentName] = append(byPkg[f.ComponentName], f)
				}
				for i := range st.components {
					if list, ok := byPkg[st.components[i].Component.Name]; ok {
						st.components[i].Findings = append(st.components[i].Findings, list...)
					}
				}
				return nil
			},
			coverageFindings: func(st *scanState) int {
				count := 0
				for _, f := range st.allFindings {
					if src, _ := f.ExtraData["source"].(string); src == "depreach" {
						count++
					}
				}
				return count
			},
		},
		{ // 5. osv-scanner
			name: "osvscanner",
			shouldRun: func(st *scanState) bool {
				return cfg.OSVBin != "" && cfg.engineEnabled("osvscanner")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if !binaryAvailable(ctx, cfg.OSVBin, "--version") {
					return nil, "OSV-Scanner CLI 不可用: " + cfg.OSVBin
				}
				items, err := RunOSVScanner(ctx, cfg.OSVBin, cfg.ProjectPath, cfg.OSV)
				if err != nil {
					return nil, "OSV-Scanner 扫描失败: " + err.Error()
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				findings := MergeToFindingsOSV(items, st.calc)
				st.allFindings = append(st.allFindings, findings...)
				byPkg := map[string][]Finding{}
				for _, f := range findings {
					byPkg[f.ComponentName] = append(byPkg[f.ComponentName], f)
				}
				for i := range st.components {
					if list, ok := byPkg[st.components[i].Component.Name]; ok {
						st.components[i].Findings = append(st.components[i].Findings, list...)
					}
				}
				return nil
			},
		},
		{ // 6. jelly
			name: "jelly",
			shouldRun: func(st *scanState) bool {
				return cfg.JellyBin != ""
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if !binaryAvailable(ctx, cfg.JellyBin, "--version") {
					return nil, "Jelly CLI 不可用: " + cfg.JellyBin
				}
				vulnsPath := cfg.JellyVulnsPath
				if vulnsPath == "" {
					vulnsPath = filepath.Join(st.ruleData.RulesDir, "jelly-vulnerabilities.json")
				}
				if info, err := os.Stat(vulnsPath); err != nil || info.IsDir() {
					return nil, "Jelly 漏洞模式文件不存在: " + vulnsPath
				}
				res, err := RunJelly(ctx, cfg.JellyBin, vulnsPath, cfg.ProjectPath, 300*time.Second)
				if err != nil {
					return nil, "Jelly 扫描失败: " + err.Error()
				}
				if res.Degradation != "" {
					st.recordDegradation("jelly", res.Degradation, "matches-file empty/invalid", "warning")
				}
				return res.Items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				findings := MergeToFindingsJelly(items, st.calc)
				st.allFindings = append(st.allFindings, findings...)
				byFile := map[string][]Finding{}
				for _, f := range findings {
					byFile[getStr(f.ExtraData, "file_name", "")] = append(byFile[getStr(f.ExtraData, "file_name", "")], f)
				}
				for i := range st.components {
					for _, compPath := range st.components[i].Component.Paths {
						normPath := filepath.Clean(compPath)
						if list, ok := byFile[normPath]; ok {
							st.components[i].Findings = append(st.components[i].Findings, list...)
							break
						}
					}
				}
				return nil
			},
		},
		{ // 7. dast（Nuclei 本地 CLI；Phase 3d）
			name: "dast",
			shouldRun: func(st *scanState) bool {
				return cfg.DastURL != "" && cfg.engineEnabled("dast")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if err := guard.ValidateOutboundURL(cfg.DastURL, cfg.AllowedOutboundHosts, "DAST 目标地址"); err != nil {
					st.recordDegradation("dast", "DAST 目标地址未通过出站安全校验", err.Error(), "warning")
					return nil, "DAST 目标地址未通过出站安全校验: " + err.Error()
				}
				templatesDir := strings.TrimSpace(cfg.DastTemplatesDir)
				if templatesDir == "" {
					templatesDir = strings.TrimSpace(os.Getenv("OPENSCA_DAST_TEMPLATES_DIR"))
				}
				var items []map[string]any
				var err error
				if cfg.DastScan != nil {
					items, err = cfg.DastScan(ctx, cfg.DastURL, cfg.DastPath, templatesDir)
				} else {
					items, err = RunNuclei(ctx, cfg.DastPath, cfg.DastURL, templatesDir, 300*time.Second)
				}
				if err != nil {
					st.recordDegradation("dast", "DAST 扫描未能完成，本次未执行", err.Error(), "warning")
					if strings.TrimSpace(cfg.DastPath) == "" && cfg.DastScan == nil {
						return nil, "DAST 工具不可用（未配置 dast_path，需 nuclei CLI）"
					}
					return nil, "DAST 扫描失败: " + err.Error()
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, MergeExternalFindings(items, "dast", "dynamic_security", "DAST_UNKNOWN", st.calc)...)
				return nil
			},
		},
		{ // 8. iast（外部报告接入 / 内置启发式）
			name: "iast",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableIast || cfg.IastReportPath != ""
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				items, degradation := RunIASTScan(cfg.ProjectPath, cfg.IastReportPath)
				if degradation != "" {
					st.recordDegradation("iast", degradation, "iast_report_path="+cfg.IastReportPath, "warning")
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, MergeExternalFindings(items, "iast", "runtime_security", "IAST_UNKNOWN", st.calc)...)
				return nil
			},
		},
		{ // 9. fuzzing（崩溃报告接入 / 内置入口语料检查）
			name: "fuzzing",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableFuzzing || cfg.FuzzingPath != ""
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				items, degradation := RunFuzzingScan(cfg.ProjectPath, cfg.FuzzingPath, cfg.FuzzingCorpusPath)
				if degradation != "" {
					st.recordDegradation("fuzzing", degradation, "fuzzing_path="+cfg.FuzzingPath, "warning")
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, MergeExternalFindings(items, "fuzzing", "fuzzing", "FUZZ_UNKNOWN", st.calc)...)
				return nil
			},
		},
		{ // 10. code_clone（Go MinHash 移植；Phase 3d）
			name: "code_clone",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableCodeClone && cfg.engineEnabled("code_clone")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				items, _, err := RunCodeClone(cfg.ProjectPath, cfg.FingerprintDBPath)
				if err != nil {
					st.recordDegradation("code_clone", "代码克隆检测失败，本次未执行", err.Error(), "warning")
					return nil, "代码克隆检测失败: " + err.Error()
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, MergeCodeCloneFindings(items, st.calc)...)
				return nil
			},
			coverageFindings: func(st *scanState) int {
				count := 0
				for _, f := range st.allFindings {
					if strings.HasPrefix(f.RuleID, "CODE_CLONE_") {
						count++
					}
				}
				return count
			},
		},
		{ // 11. secret（内置正则敏感信息扫描）
			name: "secret",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableSecretScan
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				return RunSecretScan(cfg.ProjectPath), ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, MergeExternalFindings(items, "secret", "secret", "SECRET_UNKNOWN", st.calc)...)
				return nil
			},
		},
		{ // 12. provenance（来源证明/签名元数据检查）
			name: "provenance",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableProvenanceCheck && cfg.engineEnabled("provenance")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				return RunProvenanceScan(cfg.ProjectPath), ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, MergeExternalFindings(items, "provenance", "provenance", "PROVENANCE_UNKNOWN", st.calc)...)
				return nil
			},
		},
		{ // 13. misconfig（trivy config）
			name: "misconfig",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableMisconfigCheck && cfg.TrivyBin != ""
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if !HasIACFiles(cfg.ProjectPath, 2000) {
					return nil, "未发现 IaC/镜像配置文件（Dockerfile/K8s/Terraform）"
				}
				if !binaryAvailable(ctx, cfg.TrivyBin, "--version") {
					return nil, "Trivy CLI 不可用，IaC/镜像配置合规扫描未执行"
				}
				items, err := RunTrivyConfig(ctx, cfg.TrivyBin, cfg.ProjectPath, cfg.Trivy.CacheDir, cfg.Trivy.Timeout)
				if err != nil {
					return nil, "IaC/镜像配置合规扫描失败: " + err.Error()
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, ConvertMisconfigFindings(items)...)
				return nil
			},
		},
		{ // 14. zizmor
			name: "zizmor",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableCicdCheck && cfg.engineEnabled("zizmor")
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				bin := resolveBinary(cfg.ZizmorBin, "zizmor")
				if bin == "" {
					return nil, "zizmor 不可用"
				}
				items, err := RunZizmor(ctx, bin, cfg.ProjectPath, 300*time.Second)
				if err != nil {
					return nil, "CI/CD 工作流安全检测失败: " + err.Error()
				}
				return items, ""
			},
			merge: func(st *scanState, results any) error {
				items, _ := results.([]map[string]any)
				if len(items) == 0 {
					return nil
				}
				st.allFindings = append(st.allFindings, MergeToFindingsCICD(items, st.calc)...)
				return nil
			},
		},
		{ // 15. activityCheck（ActivityScoreRule 已迁入，Phase 3d；无数据源时如实跳过）
			name: "activityCheck",
			shouldRun: func(st *scanState) bool {
				return cfg.EnableActivityCheck
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if !st.ruleData.activityHasDataSource() {
					return nil, "未配置活动度数据源（缺少 activity-snapshot.json 或 GITHUB_TOKEN）"
				}
				return map[string]any{"rule_loaded": true}, ""
			},
			merge: func(st *scanState, results any) error { return nil },
			coverageFindings: func(st *scanState) int {
				count := 0
				for _, f := range st.allFindings {
					if f.RuleID == activityRuleID {
						count++
					}
				}
				return count
			},
		},
		{ // 16. containerCheck（规则型探针：ContainerConfigRule 已迁入）
			name: "containerCheck",
			shouldRun: func(st *scanState) bool {
				return flags.ContainerCheck
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				if !HasAnyDockerfileComponents(st.components) {
					return nil, "未发现容器配置文件（Dockerfile 等）"
				}
				return map[string]any{"rule_loaded": true}, ""
			},
			merge: func(st *scanState, results any) error { return nil },
			coverageFindings: func(st *scanState) int {
				count := 0
				for _, f := range st.allFindings {
					if strings.HasPrefix(f.RuleID, "CONTAINER-") {
						count++
					}
				}
				return count
			},
		},
		{ // 17. versionPolicy（规则型探针）
			name: "versionPolicy",
			shouldRun: func(st *scanState) bool {
				return flags.VersionPolicy
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				return map[string]any{"rule_loaded": true}, ""
			},
			merge: func(st *scanState, results any) error { return nil },
			coverageFindings: func(st *scanState) int {
				return countFindingsByRule(st.allFindings, "VERSION_POLICY_001")
			},
			coverageNote: func(st *scanState, results any) string {
				if countFindingsByRule(st.allFindings, "VERSION_POLICY_001") == 0 {
					return "规则已加载，未命中"
				}
				return ""
			},
		},
		{ // 18. cnVuln（规则型探针）
			name: "cnVuln",
			shouldRun: func(st *scanState) bool {
				return flags.CNVuln
			},
			scan: func(ctx context.Context, st *scanState) (any, string) {
				found := countFindingsByRule(st.allFindings, "CN_VULN_001")
				if found > 0 {
					return map[string]any{"rule_loaded": true}, ""
				}
				d := st.ruleData
				sqliteOK := d.CNVulnSQLite != "" && d.CNVulnSQLiteRecords > 0
				jsonOK := d.FilePresent["cn_vuln_db"] && len(d.CNVuln) > 0
				if !sqliteOK && !jsonOK {
					sqlitePath := d.CNVulnSQLite
					if sqlitePath == "" {
						sqlitePath = "未配置"
					}
					jsonPath := d.CNVulnPath
					if jsonPath == "" {
						jsonPath = "未配置"
					}
					return nil, "国内漏洞库不可用：SQLite（" + sqlitePath + "）与 JSON（" + jsonPath + "）均缺失或为空，CNVuln 未产出任何结论"
				}
				return map[string]any{"rule_loaded": true}, ""
			},
			merge: func(st *scanState, results any) error { return nil },
			coverageFindings: func(st *scanState) int {
				return countFindingsByRule(st.allFindings, "CN_VULN_001")
			},
			coverageNote: func(st *scanState, results any) string {
				d := st.ruleData
				parts := []string{}
				if d.CNVulnSQLite != "" && d.CNVulnSQLiteRecords > 0 {
					note := "库 " + formatThousands(d.CNVulnSQLiteRecords) + " 条"
					if info, err := os.Stat(d.CNVulnSQLite); err == nil {
						note += "，更新于 " + info.ModTime().UTC().Format("2006-01-02")
					}
					note += "（SQLite：" + d.CNVulnSQLite + "）"
					parts = append(parts, note)
				}
				if d.CNVulnPath != "" && d.FilePresent["cn_vuln_db"] && len(d.CNVuln) > 0 {
					note := "JSON " + formatThousands(len(d.CNVuln)) + " 条"
					if info, err := os.Stat(d.CNVulnPath); err == nil {
						note += "，更新于 " + info.ModTime().UTC().Format("2006-01-02")
					}
					parts = append(parts, note)
				}
				if len(parts) == 0 {
					if countFindingsByRule(st.allFindings, "CN_VULN_001") == 0 {
						return "规则已加载，漏洞库无记录"
					}
					return ""
				}
				return strings.Join(parts, "；")
			},
		},
	}
}

func countFindingsByRule(findings []Finding, ruleID string) int {
	count := 0
	for _, f := range findings {
		if f.RuleID == ruleID {
			count++
		}
	}
	return count
}

func formatThousands(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		return s
	}
	var out strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		out.WriteString(s[:rem])
		if len(s) > rem {
			out.WriteString(",")
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			out.WriteString(",")
		}
		out.WriteString(s[i : i+3])
	}
	return out.String()
}

// WriteResultJSON 写出 result.json（与 scanner_runtime.run_task 字段一致）并返回报告 JSON 路径。
func WriteResultJSON(outputDir string, result ResultJSON) (string, error) {
	data, err := MarshalIndentNoEscape(result)
	if err != nil {
		return "", err
	}
	path := filepath.Join(outputDir, "result.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// BuildResultJSON 构造 result.json 载荷。
func BuildResultJSON(businessTaskID string, projectID any, projectName string, report *Report) ResultJSON {
	return ResultJSON{
		BusinessTaskID:  businessTaskID,
		ProjectID:       projectID,
		ProjectName:     projectName,
		OverallScore:    report.OverallScore,
		OverallLevel:    report.OverallLevel,
		TotalComponents: report.TotalComponents,
		TotalFindings:   len(report.AllFindings),
	}
}

// 确保 encoding/json 在本包被使用（供未来扩展自定义解码器）。
var _ = json.Valid
