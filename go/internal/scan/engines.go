package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// 本文件是 Python core/engines/{trivy,semgrep,osvscanner,zizmor}_engine.py 的
// 子进程封装 + 输出解析。解析函数与执行函数分离，便于用固定夹具做 golden 对比。

// execTool 运行外部工具并返回 stdout/stderr/退出码。
func execTool(ctx context.Context, timeout time.Duration, bin string, args []string) ([]byte, []byte, int, error) {
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if runCtx.Err() == context.DeadlineExceeded {
		return stdout.Bytes(), stderr.Bytes(), -1, fmt.Errorf("执行超时（%s）", timeout)
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return stdout.Bytes(), stderr.Bytes(), exitErr.ExitCode(), nil
		}
		return stdout.Bytes(), stderr.Bytes(), -1, err
	}
	return stdout.Bytes(), stderr.Bytes(), 0, nil
}

// ---- Trivy ----

// TrivyOptions 配置 trivy 调用（对齐 TrivyEngine.__init__ 的常用参数）。
type TrivyOptions struct {
	ScanType     string // "fs"（默认）或 "image"
	Severity     string
	VulnType     string // "library" / "os" / ""
	Offline      bool
	CacheDir     string
	DBRepository string
	Timeout      time.Duration
}

func buildTrivyArgs(target string, opts TrivyOptions) []string {
	scanType := opts.ScanType
	if scanType == "" {
		scanType = "fs"
	}
	args := []string{}
	if scanType == "image" {
		args = append(args, "image", target)
	} else {
		args = append(args, "fs", target)
	}
	// TrivyEngine 默认 severity="CRITICAL,HIGH,MEDIUM,LOW"、vuln_type="library"；
	// ScanEngine 阶段不覆盖这两个参数，Go 侧保持同一默认值。
	severity := opts.Severity
	if severity == "" {
		severity = "CRITICAL,HIGH,MEDIUM,LOW"
	}
	args = append(args, "--severity", severity)
	if scanType == "fs" {
		vulnType := opts.VulnType
		if vulnType == "" {
			vulnType = "library"
		}
		if vulnType == "library" || vulnType == "os" {
			args = append(args, "--vuln-type", vulnType)
		}
	}
	if opts.Offline {
		args = append(args, "--skip-db-update", "--skip-java-db-update")
	}
	if opts.CacheDir != "" {
		args = append(args, "--cache-dir", opts.CacheDir)
	}
	if opts.DBRepository != "" {
		args = append(args, "--db-repository", opts.DBRepository)
	}
	args = append(args, "--format", "json")
	return args
}

// RunTrivy 执行 trivy fs/image 扫描并返回标准化条目（对齐 TrivyEngine.scan_fs）。
func RunTrivy(ctx context.Context, bin, target string, opts TrivyOptions) ([]map[string]any, error) {
	if strings.TrimSpace(bin) == "" {
		return nil, fmt.Errorf("未配置 trivy 路径")
	}
	args := buildTrivyArgs(target, opts)
	stdout, stderr, code, err := execTool(ctx, opts.Timeout, bin, args)
	if err != nil {
		return nil, fmt.Errorf("Trivy 扫描失败: %w", err)
	}
	if len(bytes.TrimSpace(stdout)) > 0 {
		return ParseTrivyOutput(stdout)
	}
	if code != 0 {
		detail := truncateRunes(strings.TrimSpace(string(stderr)), 300)
		if detail == "" {
			detail = "无 stderr"
		}
		return nil, fmt.Errorf("Trivy 扫描失败（退出码 %d，无输出）: %s", code, detail)
	}
	return []map[string]any{}, nil
}

type trivyCVSSSource struct {
	V3Score float64 `json:"V3Score"`
	V2Score float64 `json:"V2Score"`
}

type trivyOutput struct {
	Results []struct {
		Target          string `json:"Target"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string                     `json:"VulnerabilityID"`
			Title            string                     `json:"Title"`
			Description      string                     `json:"Description"`
			Severity         string                     `json:"Severity"`
			CVSS             map[string]trivyCVSSSource `json:"CVSS"`
			PkgName          string                     `json:"PkgName"`
			InstalledVersion string                     `json:"InstalledVersion"`
			FixedVersion     string                     `json:"FixedVersion"`
			References       []string                   `json:"References"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// ParseTrivyOutput 解析 trivy JSON 输出为标准化条目（对齐 TrivyEngine._parse_output）。
func ParseTrivyOutput(stdout []byte) ([]map[string]any, error) {
	var doc trivyOutput
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return nil, fmt.Errorf("解析 Trivy JSON 输出失败: %w", err)
	}
	findings := []map[string]any{}
	severityMap := map[string]string{
		"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info",
	}
	severityScore := map[string]float64{"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 5.0, "LOW": 2.5}
	for _, result := range doc.Results {
		for _, vuln := range result.Vulnerabilities {
			sevUpper := strings.ToUpper(vuln.Severity)
			severity, ok := severityMap[sevUpper]
			if !ok {
				severity = strings.ToLower(vuln.Severity)
			}
			cvss := 0.0
			for _, src := range []string{"nvd", "redhat", "github"} {
				if entry, ok := vuln.CVSS[src]; ok {
					if entry.V3Score != 0 {
						cvss = entry.V3Score
						break
					}
					if entry.V2Score != 0 {
						cvss = entry.V2Score
						break
					}
				}
			}
			if cvss == 0 {
				cvss = severityScore[sevUpper]
			}
			refs := vuln.References
			if refs == nil {
				refs = []string{}
			}
			findings = append(findings, map[string]any{
				"id":              vuln.VulnerabilityID,
				"title":           vuln.Title,
				"description":     vuln.Description,
				"severity":        severity,
				"cvss_score":      cvss,
				"package_name":    vuln.PkgName,
				"package_version": vuln.InstalledVersion,
				"fixed_version":   vuln.FixedVersion,
				"source":          "trivy",
				"pkg_path":        result.Target,
				"pkg_type":        result.Type,
				"references":      refs,
			})
		}
	}
	return findings, nil
}

// RunTrivyDependencyDocument 取 CycloneDX 依赖文档（对齐 TrivyEngine.dependency_document）。
// 失败返回 nil（调用方降级，不造边）。
func RunTrivyDependencyDocument(ctx context.Context, bin, target string, offline bool, cacheDir string, timeout time.Duration) map[string]any {
	if strings.TrimSpace(bin) == "" {
		return nil
	}
	args := []string{"fs", "--format", "cyclonedx", "--quiet", target}
	if offline {
		args = append(args, "--skip-db-update", "--skip-java-db-update")
	}
	if cacheDir != "" {
		args = append(args, "--cache-dir", cacheDir)
	}
	stdout, _, _, err := execTool(ctx, timeout, bin, args)
	if err != nil || len(bytes.TrimSpace(stdout)) == 0 {
		return nil
	}
	var doc map[string]any
	if json.Unmarshal(stdout, &doc) != nil {
		return nil
	}
	return doc
}

// ---- Semgrep ----

// SemgrepOptions 配置 semgrep 调用。
type SemgrepOptions struct {
	Config    string
	Severity  string
	MaxMemory int
	Timeout   time.Duration
}

func buildSemgrepArgs(target string, opts SemgrepOptions) []string {
	args := []string{"scan", "--json"}
	if opts.Severity != "" {
		for _, part := range strings.Split(opts.Severity, ",") {
			if level := strings.TrimSpace(part); level != "" {
				args = append(args, "--severity", level)
			}
		}
	}
	args = append(args, "--no-git-ignore", "--no-rewrite-rule-ids")
	if opts.Config != "" && opts.Config != "auto" {
		args = append(args, "--config", opts.Config)
	}
	if opts.MaxMemory > 0 {
		args = append(args, "--max-memory", fmt.Sprintf("%d", opts.MaxMemory))
	}
	args = append(args, target)
	return args
}

// RunSemgrep 执行 semgrep 并返回标准化条目（对齐 SemgrepEngine.scan）。
func RunSemgrep(ctx context.Context, bin, target string, opts SemgrepOptions) ([]map[string]any, error) {
	if strings.TrimSpace(bin) == "" {
		return nil, fmt.Errorf("未配置 semgrep 路径")
	}
	// semgrep 退出码 0=无发现、1=有发现；其他退出码是执行/配置错误。
	stdout, stderr, code, err := execTool(ctx, opts.Timeout, bin, buildSemgrepArgs(target, opts))
	if err != nil {
		return nil, fmt.Errorf("Semgrep 扫描失败: %w", err)
	}
	if code != 0 && code != 1 {
		return nil, fmt.Errorf("Semgrep 扫描失败（exit=%d）: %s", code, strings.TrimSpace(truncateRunes(string(stderr), 300)))
	}
	if len(bytes.TrimSpace(stdout)) == 0 {
		if code != 0 {
			return nil, fmt.Errorf("Semgrep 未返回有效输出（exit=%d）: %s", code, strings.TrimSpace(truncateRunes(string(stderr), 300)))
		}
		return []map[string]any{}, nil
	}
	if !json.Valid(stdout) {
		return nil, fmt.Errorf("Semgrep 输出不是合法 JSON（exit=%d）", code)
	}
	return ParseSemgrepOutput(stdout), nil
}

type semgrepOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
		Extra struct {
			Message    string         `json:"message"`
			Severity   string         `json:"severity"`
			Metadata   map[string]any `json:"metadata"`
			Lines      string         `json:"lines"`
			FixedLines []string       `json:"fixed_lines"`
		} `json:"extra"`
	} `json:"results"`
}

func inferSemgrepCategory(checkID string) string {
	lower := strings.ToLower(checkID)
	switch {
	case strings.Contains(lower, ".security."):
		return "security"
	case strings.Contains(lower, ".bugfix.") || strings.Contains(lower, ".bug-safety."):
		return "bug"
	case strings.Contains(lower, ".performance."):
		return "performance"
	case strings.Contains(lower, ".best-practice."):
		return "best_practice"
	case strings.Contains(lower, ".maintainability."):
		return "maintainability"
	default:
		return "code_quality"
	}
}

// ParseSemgrepOutput 解析 semgrep JSON 输出（对齐 SemgrepEngine._parse_output）。
func ParseSemgrepOutput(stdout []byte) []map[string]any {
	findings := []map[string]any{}
	var doc semgrepOutput
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return findings
	}
	sevMap := map[string]string{"ERROR": "high", "WARNING": "medium", "INFO": "info"}
	for _, result := range doc.Results {
		message := result.Extra.Message
		sevUpper := strings.ToUpper(result.Extra.Severity)
		severity, ok := sevMap[sevUpper]
		if !ok {
			severity = strings.ToLower(result.Extra.Severity)
		}
		metadata := result.Extra.Metadata
		if metadata == nil {
			metadata = map[string]any{}
		}
		var cve any = ""
		if v, ok := metadata["cve"]; ok && v != nil {
			cve = v
		} else {
			cve = ""
		}
		references := getStrSlice(metadata, "references")
		fix := getStr(metadata, "fix", "")
		if fix == "" && len(result.Extra.FixedLines) > 0 {
			fix = strings.Join(result.Extra.FixedLines, "\n")
		}
		title := result.CheckID
		if message != "" {
			title = truncateRunes(message, 80)
		}
		findings = append(findings, map[string]any{
			"id":           result.CheckID,
			"title":        title,
			"description":  message,
			"severity":     severity,
			"category":     inferSemgrepCategory(result.CheckID),
			"file_path":    result.Path,
			"start_line":   result.Start.Line,
			"end_line":     result.End.Line,
			"code_snippet": result.Extra.Lines,
			"fix":          fix,
			"cve":          cve,
			"source":       "semgrep",
			"references":   references,
		})
	}
	return findings
}

// ---- OSV-Scanner ----

// OSVOptions 配置 osv-scanner 调用。
type OSVOptions struct {
	Offline   bool
	Recursive bool
	Timeout   time.Duration
}

func buildOSVArgs(target, outputPath string, opts OSVOptions) []string {
	args := []string{"scan", "source", "--format", "json"}
	if opts.Offline {
		args = append(args, "--offline", "--offline-vulnerabilities")
	}
	args = append(args, "--output", outputPath)
	if opts.Recursive {
		args = append(args, "-r")
	}
	args = append(args, target)
	return args
}

// RunOSVScanner 执行 osv-scanner 并返回标准化条目（对齐 OSVScannerEngine._run_scan）。
func RunOSVScanner(ctx context.Context, bin, target string, opts OSVOptions) ([]map[string]any, error) {
	if strings.TrimSpace(bin) == "" {
		return nil, fmt.Errorf("未配置 osv-scanner 路径")
	}
	tmpFile, err := os.CreateTemp("", "*_osvscanner.json")
	if err != nil {
		return nil, fmt.Errorf("创建 osv-scanner 临时输出失败: %w", err)
	}
	outputPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(outputPath)

	// osv-scanner 退出码 0=无发现、1=有发现；其余为执行错误。
	_, stderr, code, runErr := execTool(ctx, opts.Timeout, bin, buildOSVArgs(target, outputPath, opts))
	if runErr != nil {
		return nil, fmt.Errorf("OSV-Scanner 扫描失败: %w", runErr)
	}
	if code != 0 && code != 1 {
		return nil, fmt.Errorf("OSV-Scanner 扫描失败（exit=%d）: %s", code, strings.TrimSpace(truncateRunes(string(stderr), 300)))
	}
	data, readErr := os.ReadFile(outputPath)
	if readErr != nil || len(bytes.TrimSpace(data)) == 0 {
		if code != 0 {
			return nil, fmt.Errorf("OSV-Scanner 未返回有效输出（exit=%d）: %s", code, strings.TrimSpace(truncateRunes(string(stderr), 300)))
		}
		return []map[string]any{}, nil
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("OSV-Scanner 输出不是合法 JSON（exit=%d）", code)
	}
	return ParseOSVOutput(data), nil
}

type osvAnalysisEntry struct {
	Called *bool `json:"called"`
}

type osvOutput struct {
	Results []struct {
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Groups []struct {
				IDs                  []string                    `json:"ids"`
				MaxSeverity          string                      `json:"max_severity"`
				ExperimentalAnalysis map[string]osvAnalysisEntry `json:"experimental_analysis"`
			} `json:"groups"`
			Vulnerabilities []struct {
				ID               string   `json:"id"`
				Aliases          []string `json:"aliases"`
				Summary          string   `json:"summary"`
				Details          string   `json:"details"`
				DatabaseSpecific struct {
					Severity string `json:"severity"`
				} `json:"database_specific"`
				Affected []struct {
					Ranges []struct {
						Type   string           `json:"type"`
						Events []map[string]any `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
				References []struct {
					URL string `json:"url"`
				} `json:"references"`
			} `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

// ParseOSVOutput 解析 OSV-Scanner JSON 输出（对齐 OSVScannerEngine._parse_output）。
func ParseOSVOutput(data []byte) []map[string]any {
	findings := []map[string]any{}
	var doc osvOutput
	if err := json.Unmarshal(data, &doc); err != nil {
		return findings
	}
	sevMap := map[string]string{
		"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low",
		"UNKNOWN": "info", "NONE": "info",
	}
	cvssMap := map[string]float64{"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.5, "LOW": 2.5, "NONE": 0.0}
	for _, result := range doc.Results {
		for _, pkgEntry := range result.Packages {
			pkg := pkgEntry.Package
			type groupInfo struct {
				ids      []string
				maxSev   string
				analysis map[string]osvAnalysisEntry
			}
			groupMap := map[string]groupInfo{}
			for _, g := range pkgEntry.Groups {
				gi := groupInfo{ids: g.IDs, maxSev: g.MaxSeverity, analysis: g.ExperimentalAnalysis}
				for _, vid := range g.IDs {
					groupMap[vid] = gi
				}
			}
			for _, vuln := range pkgEntry.Vulnerabilities {
				cveID := vuln.ID
				for _, alias := range vuln.Aliases {
					if strings.HasPrefix(alias, "CVE-") {
						cveID = alias
						break
					}
				}
				gi := groupMap[vuln.ID]
				sevText := gi.maxSev
				if sevText == "" {
					sevText = "UNKNOWN"
				}
				sevUpper := strings.ToUpper(strings.TrimSpace(sevText))
				severity, ok := sevMap[sevUpper]
				if !ok {
					severity = strings.ToLower(strings.TrimSpace(sevText))
				}
				var called *bool
				if gi.analysis != nil {
					if a, ok := gi.analysis[vuln.ID]; ok {
						called = a.Called
					}
				}
				cvss := cvssMap[strings.ToUpper(vuln.DatabaseSpecific.Severity)]
				fixed := []string{}
				seenFixed := map[string]bool{}
				for _, affected := range vuln.Affected {
					for _, r := range affected.Ranges {
						if r.Type != "ECOSYSTEM" {
							continue
						}
						for _, event := range r.Events {
							if v, ok := event["fixed"]; ok && v != nil {
								vs := pyString(v)
								if !seenFixed[vs] {
									seenFixed[vs] = true
									fixed = append(fixed, vs)
								}
							} else if v, ok := event["last_affected"]; ok && v != nil {
								vs := "<=" + pyString(v)
								if !seenFixed[vs] {
									seenFixed[vs] = true
									fixed = append(fixed, vs)
								}
							}
						}
					}
				}
				references := []string{}
				for _, ref := range vuln.References {
					if ref.URL != "" {
						references = append(references, ref.URL)
					}
				}
				title := vuln.Summary
				if title == "" {
					title = cveID
				}
				desc := vuln.Details
				if desc == "" {
					desc = vuln.Summary
				}
				var isCalled any
				if called != nil {
					isCalled = *called
				}
				findings = append(findings, map[string]any{
					"id":              cveID,
					"title":           title,
					"description":     desc,
					"severity":        severity,
					"cvss_score":      cvss,
					"package_name":    pkg.Name,
					"package_version": pkg.Version,
					"fixed_version":   strings.Join(fixed, ", "),
					"ecosystem":       pkg.Ecosystem,
					"source":          "osv-scanner",
					"osv_id":          vuln.ID,
					"is_called":       isCalled,
					"references":      references,
				})
			}
		}
	}
	return findings
}

// ---- zizmor ----

// WorkflowTargets 返回待分析的 workflow 目录；无 workflow 文件返回空（对齐 ZizmorEngine.workflow_targets）。
func WorkflowTargets(projectPath string) []string {
	info, err := os.Stat(projectPath)
	if err != nil || !info.IsDir() {
		return nil
	}
	workflows := filepath.Join(projectPath, ".github", "workflows")
	wInfo, err := os.Stat(workflows)
	if err != nil || !wInfo.IsDir() {
		return nil
	}
	matches, _ := filepath.Glob(filepath.Join(workflows, "*.y*ml"))
	if len(matches) == 0 {
		return nil
	}
	return []string{workflows}
}

// ResolveZizmorReportPath 把 SARIF 相对 uri 还原为文件路径（对齐 ZizmorEngine._resolve_report_path）。
func ResolveZizmorReportPath(uri, projectRoot, target string) string {
	if uri == "" {
		return ""
	}
	if filepath.IsAbs(uri) {
		return uri
	}
	base := target
	if strings.HasPrefix(strings.ReplaceAll(uri, "\\", "/"), ".github/") {
		base = projectRoot
	}
	return filepath.Join(base, uri)
}

// RunZizmor 执行 zizmor 并返回标准化条目（对齐 ZizmorEngine.scan）。
func RunZizmor(ctx context.Context, bin, projectPath string, timeout time.Duration) ([]map[string]any, error) {
	targets := WorkflowTargets(projectPath)
	if len(targets) == 0 {
		return []map[string]any{}, nil
	}
	if strings.TrimSpace(bin) == "" {
		return nil, fmt.Errorf("未配置 zizmor 路径")
	}
	findings := []map[string]any{}
	for _, target := range targets {
		stdout, stderr, code, err := execTool(ctx, timeout, bin, []string{"--offline", "--format", "sarif", target})
		if err != nil {
			return findings, fmt.Errorf("zizmor 执行失败: %w", err)
		}
		if code != 0 && code != 1 {
			return findings, fmt.Errorf("zizmor 执行失败（exit=%d）: %s", code, strings.TrimSpace(truncateRunes(string(stderr), 300)))
		}
		if len(bytes.TrimSpace(stdout)) == 0 {
			if code != 0 {
				return findings, fmt.Errorf("zizmor 未返回有效 SARIF（exit=%d）: %s", code, strings.TrimSpace(truncateRunes(string(stderr), 300)))
			}
			continue
		}
		var sarif map[string]any
		if json.Unmarshal(stdout, &sarif) != nil {
			return findings, fmt.Errorf("zizmor 输出不是合法 SARIF JSON（exit=%d）", code)
		}
		parsed := ParseSARIF(sarif, "zizmor", "cicd")
		for _, item := range parsed {
			item["file_path"] = ResolveZizmorReportPath(getStr(item, "file_path", ""), projectPath, target)
		}
		findings = append(findings, parsed...)
	}
	return findings, nil
}
