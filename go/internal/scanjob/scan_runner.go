package scanjob

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opensca/go/internal/artifacts"
	enginepkg "opensca/go/internal/engine"
	"opensca/go/internal/guard"
	"opensca/go/internal/intelfeed"
	"opensca/go/internal/scan"

	"github.com/bodgit/sevenzip"
)

// ScanRunner 是 Go 版扫描任务执行器（对应 Python service/scanner_runtime.py::ScannerRuntime）：
//   - 输入：repo_url（git clone，含 SSRF 护栏与凭据注入）或 input_object_key（对象存储下载 +
//     安全解包 zip/jar/war/tar.gz/tgz/tar/.7z）；
//   - 扫描：调用 internal/scan 的 Scanner（trivy/semgrep/osv-scanner/zizmor/opensca-cli + 默认规则）；
//   - 输出：写出 result.json（摘要）与 report.json（完整报告）；若请求 formats 含 html/pdf，
//     调用 opensca-doc sidecar（POST /api/internal/reports/render）渲染自包含 HTML/PDF 后
//     一并上传；上传到 <output_prefix>/ 并返回对象键。
//
// Phase 3d 起扫描期 AI（恶意包检测 / LLM 版本抽取）由 opensca-ai sidecar 承接；
// 模型/LLM 不可用时如实降级并写入 detector_status / degradations，不再 fail-fast。
type ScanRunner struct {
	Store                artifacts.Store
	RulesDir             string
	WorkRoot             string
	GitBin               string
	AllowedOutboundHosts []string
	SCMToken             string
	SCMUsername          string
	Now                  func() time.Time
	// DocURL / AIURL / InternalToken 用于调用 sidecar：
	//   - DocURL：opensca-doc 渲染 HTML/PDF（空时回落 OPENSCA_DOC_URL，默认 http://opensca-doc:8000）；
	//   - AIURL：opensca-ai 的 DepReach 适配（空时回落 OPENSCA_AI_URL，默认 http://opensca-ai:8000）；
	//   - InternalToken：内部凭据（空时回落 OPENSCA_INTERNAL_TOKEN）。
	DocURL             string
	AIURL              string
	InternalToken      string
	RenderHTTPClient   *http.Client
	DepReachHTTPClient *http.Client
	AIHTTPClient       *http.Client
}

const unknownBinaryRejectBytes = 64 * 1024 * 1024

// archiveSuffixes 是需要先解包再扫描的制品后缀（与 Python scanner_runtime 对齐 + .tar.gz）。
var archiveSuffixes = []string{".zip", ".jar", ".war", ".tgz", ".tar.gz", ".tar", ".gz", ".7z"}

func isArchiveName(name string) bool {
	lower := strings.ToLower(name)
	for _, suffix := range archiveSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// Run 实现 scanjob.Runner。
func (r *ScanRunner) Run(ctx context.Context, request map[string]any, progress ProgressFunc) (Result, error) {
	if r.Store == nil {
		return Result{}, errors.New("ScanRunner 未配置对象存储")
	}
	if err := ValidateRequestPaths(request); err != nil {
		return Result{}, err
	}
	businessTaskID := reqString(request, "business_task_id", "")
	if strings.TrimSpace(businessTaskID) == "" {
		return Result{}, errors.New("business_task_id 不能为空")
	}
	outputPrefix, err := cleanOutputPrefix(reqString(request, "output_prefix", ""))
	if err != nil {
		return Result{}, err
	}
	formats, renderFormats, err := resolveFormats(request)
	if err != nil {
		return Result{}, err
	}
	if err := rejectUnsupportedRequest(request); err != nil {
		return Result{}, err
	}
	enabledEngines, err := resolveEnabledEngines(request)
	if err != nil {
		return Result{}, err
	}

	if root := strings.TrimSpace(r.WorkRoot); root != "" {
		// opensca-ai（DepReach）需在共享卷中读取 project_path，工作目录根必须先存在。
		if err := os.MkdirAll(root, 0o755); err != nil {
			return Result{}, fmt.Errorf("创建扫描工作目录根失败: %w", err)
		}
	}
	workDir, err := os.MkdirTemp(r.WorkRoot, "opensca-scan-go-")
	if err != nil {
		return Result{}, fmt.Errorf("创建任务工作目录失败: %w", err)
	}
	defer os.RemoveAll(workDir)

	outputDir := filepath.Join(workDir, "output")
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("创建输出目录失败: %w", err)
	}

	reportProgress(progress, 12, "正在准备扫描输入…")
	projectTarget, err := r.resolveInput(ctx, request, workDir)
	if err != nil {
		return Result{}, err
	}

	cfg := r.buildScanConfig(request, projectTarget, outputDir, formats, enabledEngines, progress)
	scanner := &scan.Scanner{Config: cfg}
	report, err := scanner.Run(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("扫描执行失败: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	// 明细报告：Spring 优先读取 report_object_keys 中以 /report.json 结尾的对象。
	reportJSON, err := scan.MarshalIndentNoEscape(scan.RenderReportJSON(report))
	if err != nil {
		return Result{}, fmt.Errorf("序列化报告失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outputDir, "report.json"), reportJSON, 0o644); err != nil {
		return Result{}, fmt.Errorf("写入 report.json 失败: %w", err)
	}
	projectIDText := reqString(request, "project_id", "")
	projectName := reqString(request, "project_name", "")
	// Phase 3p：写入共享组件 feed，供 intel_bridge 替代 legacy scan_results.json。
	if _, err := intelfeed.Write(report, businessTaskID, projectIDText, projectName); err != nil {
		log.Printf("scanjob: 写入组件 feed 失败 task=%s: %v", businessTaskID, err)
	}
	projectID := any(projectIDText)
	resultPayload := scan.BuildResultJSON(businessTaskID, projectID, projectName, report)
	if _, err := scan.WriteResultJSON(outputDir, resultPayload); err != nil {
		return Result{}, fmt.Errorf("写入 result.json 失败: %w", err)
	}

	if len(renderFormats) > 0 {
		reportProgress(progress, 97, "正在渲染 "+strings.Join(renderFormats, "/")+" 报告…")
		if err := r.renderReports(ctx, report, projectTarget, outputDir, renderFormats, cfg.ReportTemplate); err != nil {
			return Result{}, err
		}
	}

	reportProgress(progress, 98, "正在上传扫描产物…")
	resultKey := outputPrefix + "/result.json"
	if _, err := r.Store.UploadFile(ctx, filepath.Join(outputDir, "result.json"), resultKey, "application/json"); err != nil {
		return Result{}, fmt.Errorf("上传 result.json 失败: %w", err)
	}
	uploaded, err := r.Store.UploadDirectory(ctx, outputDir, outputPrefix)
	if err != nil {
		return Result{}, fmt.Errorf("上传扫描产物失败: %w", err)
	}
	reportKeys := make([]string, 0, len(uploaded))
	for _, obj := range uploaded {
		reportKeys = append(reportKeys, obj.Key)
	}
	summary := map[string]any{
		"overall_score":    report.OverallScore,
		"overall_level":    report.OverallLevel,
		"total_components": report.TotalComponents,
		"total_findings":   len(report.AllFindings),
		"engine_coverage":  report.EngineCoverage,
	}
	return Result{
		Summary:          summary,
		ResultObjectKey:  resultKey,
		ReportObjectKeys: reportKeys,
	}, nil
}

func reportProgress(progress ProgressFunc, percent int, message string) {
	if progress == nil {
		return
	}
	progress(percent, message)
}

// cleanOutputPrefix 规整对象键前缀并拒绝路径穿越。
func cleanOutputPrefix(raw string) (string, error) {
	p := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	parts := []string{}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", fmt.Errorf("output_prefix 非法（含 ..）: %s", raw)
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return "", errors.New("output_prefix 不能为空")
	}
	return strings.Join(parts, "/"), nil
}

// resolveFormats 解析 formats：默认 ["json"]；显式空数组报错。
// 返回（Go 扫描核心渲染的格式, 需调用 opensca-doc sidecar 渲染的格式）：
//   - json 始终在 scanFormats 中（Spring 入库依赖 report.json）；
//   - cyclonedx 由 Go 生成；
//   - html / pdf 交给 opensca-doc sidecar（/api/internal/reports/render）渲染；
//   - 其它未知格式与 Python 一致：忽略。
func resolveFormats(request map[string]any) (scanFormats []string, renderFormats []string, err error) {
	list, present := reqStringList(request, "formats")
	if !present {
		return []string{"json"}, nil, nil
	}
	if len(list) == 0 {
		return nil, nil, errors.New("至少指定一种输出格式")
	}
	scanFormats = []string{"json"}
	renderFormats = []string{}
	seen := map[string]bool{"json": true}
	for _, raw := range list {
		f := strings.ToLower(strings.TrimSpace(raw))
		if f == "" || seen[f] {
			continue
		}
		switch f {
		case "json":
			continue
		case "cyclonedx":
			seen[f] = true
			scanFormats = append(scanFormats, f)
		case "html", "pdf":
			seen[f] = true
			renderFormats = append(renderFormats, f)
		default:
			// 与 Python 一致：不支持的格式忽略
		}
	}
	return scanFormats, renderFormats, nil
}

// rejectUnsupportedRequest 对尚未迁入但会影响结果可信度的请求能力 fail-fast（不静默忽略）。
//
// Phase 3d 起 AI 恶意包检测与 LLM 版本区间抽取均由 opensca-ai sidecar 承接，自定义规则由
// Go 直接加载；目前不再有需要 fail-fast 的扫描选项（保留函数作为后续扩展点）。
func rejectUnsupportedRequest(request map[string]any) error {
	return nil
}

func resolveEnabledEngines(request map[string]any) ([]string, error) {
	raw, exists := request["enabled_engines"]
	if !exists || raw == nil {
		return nil, nil
	}
	list, ok := reqStringList(request, "enabled_engines")
	if !ok {
		return nil, errors.New("enabled_engines 必须为字符串数组")
	}
	normalized, err := enginepkg.Normalize(list)
	if err != nil {
		return nil, err
	}
	return normalized, nil
}

func (r *ScanRunner) buildScanConfig(request map[string]any, projectPath, outputDir string, formats, enabledEngines []string, progress ProgressFunc) scan.Config {
	scanTimeout := 300 * time.Second
	if r.Now != nil {
		_ = r.Now // 时间注入用于测试；扫描内部 Now 单独透传
	}
	dastPath := strings.TrimSpace(reqString(request, "dast_path", ""))
	if dastPath == "" {
		// 部署方可在镜像内预置 nuclei 并通过 OPENSCA_DAST_PATH 提供默认工具路径
		dastPath = strings.TrimSpace(os.Getenv("OPENSCA_DAST_PATH"))
	}
	offlineNetwork := scan.NetworkModeOffline()
	cfg := scan.Config{
		ProjectPath:           projectPath,
		ProjectName:           strings.TrimSpace(reqString(request, "project_name", "")),
		ScanScope:             strings.ToLower(strings.TrimSpace(reqString(request, "scan_scope", "all"))),
		ReportTemplate:        strings.ToLower(strings.TrimSpace(reqString(request, "report_template", "default"))),
		OutputDir:             outputDir,
		Formats:               formats,
		OpenSCABin:            strings.TrimSpace(os.Getenv("OPEN_SCA_CLI_PATH")),
		OpenSCAConfig:         resolveOpenSCAConfigPath(),
		TrivyBin:              reqString(request, "trivy_path", ""),
		Trivy:                 scan.TrivyOptions{ScanType: reqString(request, "trivy_scan_type", "fs"), Offline: offlineNetwork, Timeout: scanTimeout},
		SemgrepBin:            reqString(request, "semgrep_path", ""),
		Semgrep:               scan.SemgrepOptions{Config: reqString(request, "semgrep_config", "auto"), Timeout: scanTimeout},
		OSVBin:                reqString(request, "osvscanner_path", ""),
		OSV:                   scan.OSVOptions{Offline: offlineNetwork, Recursive: true, Timeout: scanTimeout},
		DepreachPath:          reqString(request, "depreach_path", ""),
		JellyBin:              reqString(request, "jelly_path", ""),
		DastURL:               reqString(request, "dast_url", ""),
		DastPath:              dastPath,
		DastTemplatesDir:      strings.TrimSpace(reqString(request, "dast_templates_dir", "")),
		AllowedOutboundHosts:  r.AllowedOutboundHosts,
		EnableIast:            reqBool(request, "enable_iast", false),
		IastPath:              reqString(request, "iast_path", ""),
		IastReportPath:        reqString(request, "iast_report_path", ""),
		EnableFuzzing:         reqBool(request, "enable_fuzzing", false),
		FuzzingPath:           reqString(request, "fuzzing_path", ""),
		FuzzingCorpusPath:     reqString(request, "fuzzing_corpus_path", ""),
		EnableCodeClone:       reqBool(request, "enable_code_clone", false),
		FingerprintDBPath:     strings.TrimSpace(reqString(request, "fingerprint_db_path", "")),
		EnableSecretScan:      reqBool(request, "enable_secret_scan", false),
		EnableProvenanceCheck: reqBool(request, "enable_provenance_check", false),
		EnableMisconfigCheck:  reqBool(request, "enable_misconfig_check", false),
		EnableCicdCheck:       reqBool(request, "enable_cicd_check", false),
		ZizmorBin:             reqString(request, "zizmor_path", ""),
		EnableContainerCheck:  reqBool(request, "enable_container_check", false),
		EnableLifecycleCheck:  reqBool(request, "enable_lifecycle_check", false),
		EnableActivityCheck:   reqBool(request, "enable_activity_check", false),
		EnableCompliance:      reqBool(request, "enable_compliance", false),
		EnableSummary:         reqBool(request, "enable_summary", false),
		RulesDir:              resolveRunnerRulesDir(r.RulesDir),
		CustomRulesPath:       strings.TrimSpace(reqString(request, "custom_rules_path", "")),
		EnableAI:              reqBool(request, "enable_ai", false),
		AIModelPath:           strings.TrimSpace(reqString(request, "ai_model_path", "")),
		AIThreshold:           reqFloat(request, "ai_threshold", 0.8),
		EnableLLM:             reqBool(request, "enable_llm", false),
		LLMAPIKey:             reqString(request, "llm_api_key", ""),
		LLMEndpoint:           strings.TrimSpace(reqString(request, "llm_endpoint", "")),
		AIMaliciousScan:       r.scanAIMalicious,
		VEXDocument:           reqString(request, "vex_document", ""),
		CNVulnDB:              reqString(request, "cn_vuln_db", ""),
		JellyVulnsPath:        reqString(request, "jelly_vulns_path", ""),
		RuleFlags: scan.RuleFlags{
			CNVuln:        reqBool(request, "enable_cn_vuln", true),
			Malicious:     reqBool(request, "enable_malicious", true),
			SourceRisk:    reqBool(request, "enable_source_risk", true),
			VersionPolicy: reqBool(request, "enable_version_policy", true),
			LicenseCheck:  reqBool(request, "enable_license_check", true),
		},
		HasRuleFlags:   true,
		EnabledEngines: enabledEngines,
		DedupStrategy:  reqString(request, "dedup_strategy", "standard"),
		WeightsPath:    strings.TrimSpace(os.Getenv("OPENSCA_WEIGHTS_PATH")),
		Now:            r.Now,
		Progress:       func(percent int, message string) { reportProgress(progress, percent, message) },
	}
	if cfg.Trivy.ScanType == "" {
		cfg.Trivy.ScanType = "fs"
	}
	if cfg.Semgrep.Config == "" {
		cfg.Semgrep.Config = "auto"
	}
	if cfg.DedupStrategy == "" {
		cfg.DedupStrategy = "standard"
	}
	if strings.TrimSpace(cfg.DepreachPath) != "" {
		cfg.DepReachScan = r.scanDepReach
	}
	// 版本区间抽取走 opensca-ai sidecar；未配置 AIURL（如单测/无 sidecar 部署）时保持旧行为不调用。
	if r.aiSidecarURL() != "" {
		cfg.VersionRangeScan = r.scanVersionRanges
	}
	return cfg
}

// resolveRunnerRulesDir 解析规则数据目录（对齐 Python runtime_mode.rules_dir）：
// 显式配置 → OPENSCA_RULES_DIR → libpack 的 platform/（存在时）→ 容器内默认路径。
func resolveOpenSCAConfigPath() string {
	if v := strings.TrimSpace(os.Getenv("OPENSCA_CLI_CONFIG")); v != "" {
		return v
	}
	// 标准容器部署把配置挂在 /app/config.json；存在时显式传给 opensca-cli -config。
	if info, err := os.Stat("/app/config.json"); err == nil && !info.IsDir() {
		return "/app/config.json"
	}
	return ""
}

func resolveRunnerRulesDir(configured string) string {
	candidates := []string{strings.TrimSpace(configured), strings.TrimSpace(os.Getenv("OPENSCA_RULES_DIR"))}
	if root := strings.TrimSpace(os.Getenv("OPENSCA_LIBPACK_ROOT")); root != "" {
		candidates = append(candidates, filepath.Join(root, "platform"))
	}
	candidates = append(candidates, "/app/opensca_scanner/rules", "/app/rules")
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return ""
}

// resolveInput 决定扫描目标：仓库 clone 优先，其次上传制品；都为空则明确报错。
func (r *ScanRunner) resolveInput(ctx context.Context, request map[string]any, workDir string) (string, error) {
	repoURL := strings.TrimSpace(reqString(request, "repo_url", ""))
	if repoURL != "" {
		branch := strings.TrimSpace(reqString(request, "repo_branch", ""))
		targetDir := filepath.Join(workDir, "repo")
		if err := r.cloneRepo(ctx, repoURL, branch, targetDir); err != nil {
			return "", err
		}
		return targetDir, nil
	}
	inputKey := strings.TrimSpace(reqString(request, "input_object_key", ""))
	if inputKey != "" {
		inputFile := filepath.Join(workDir, filepath.Base(strings.ReplaceAll(inputKey, "\\", "/")))
		if err := r.Store.DownloadFile(ctx, inputKey, inputFile); err != nil {
			return "", fmt.Errorf("下载输入制品失败（%s）: %w", inputKey, err)
		}
		info, err := os.Stat(inputFile)
		if err != nil {
			return "", fmt.Errorf("读取输入制品失败: %w", err)
		}
		fileName := filepath.Base(inputFile)
		if isArchiveName(fileName) {
			return extractArchive(inputFile, filepath.Join(workDir, "project"))
		}
		if info.Size() >= unknownBinaryRejectBytes {
			return "", fmt.Errorf(
				"不支持的制品格式: %s（%dMB）。大体积文件疑似压缩包，但格式不在支持列表（%s）；请转换为受支持的格式后重传，避免静默产出 0 条发现",
				fileName, info.Size()/(1024*1024), strings.Join(sortedStrings(archiveSuffixes), ", "),
			)
		}
		return inputFile, nil
	}
	return "", errors.New(`缺少输入：repo_url 与 input_object_key 都为空——拒绝扫描空目录（空目录产出的"0 条"会被误读成"很干净"）`)
}

func sortedStrings(in []string) []string {
	out := append([]string{}, in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// cloneRepo 把仓库 clone 到 targetDir（对齐 Python webhook_handler.clone_repo）。
func (r *ScanRunner) cloneRepo(ctx context.Context, repoURL, branch, targetDir string) error {
	if err := guard.ValidateOutboundURL(repoURL, r.AllowedOutboundHosts, "Webhook 仓库地址"); err != nil {
		return err
	}
	gitBin := strings.TrimSpace(r.GitBin)
	if gitBin == "" {
		gitBin = "git"
	}
	env := gitEnv(repoURL, r.SCMToken, r.SCMUsername)
	branchArgs := []string{}
	if branch != "" {
		branchArgs = append(branchArgs, "--branch", branch)
	}
	attempts := [][]string{
		append(append([]string{"-c", "credential.helper=", "clone", "--depth", "1"}, branchArgs...), repoURL, targetDir),
		append(append([]string{"-c", "credential.helper=", "clone"}, branchArgs...), repoURL, targetDir),
	}
	lastErr := ""
	for i, args := range attempts {
		if i > 0 {
			_ = os.RemoveAll(targetDir)
		}
		runCtx, cancel := context.WithTimeout(ctx, 300*time.Second)
		cmd := exec.CommandContext(runCtx, gitBin, args...)
		cmd.Env = env
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		timedOut := runCtx.Err() == context.DeadlineExceeded
		cancel()
		if err == nil {
			return nil
		}
		if timedOut {
			lastErr = "git clone 超时（300s）"
		} else if errors.Is(err, exec.ErrNotFound) {
			lastErr = "git 未安装，无法 clone"
		} else {
			text := strings.TrimSpace(out.String())
			if len(text) > 500 {
				text = text[len(text)-500:]
			}
			lastErr = text
			if lastErr == "" {
				lastErr = err.Error()
			}
		}
	}
	branchLabel := branch
	if branchLabel == "" {
		branchLabel = "默认"
	}
	return fmt.Errorf(
		"仓库 clone 失败：%s（分支 %s）。请检查地址可达性、内网仓库是否在 OPENSCA_ALLOWED_OUTBOUND_HOSTS 放行、凭据（OPENSCA_SCM_TOKEN）与分支是否存在；%s",
		repoURL, branchLabel, lastErr,
	)
}

// gitEnv 构造 git 子进程环境：不交互、不借用宿主机凭据；令牌以环境变量注入而非 argv。
func gitEnv(repoURL, token, username string) []string {
	env := []string{}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "GIT_TERMINAL_PROMPT" || strings.HasPrefix(name, "GIT_CONFIG_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	resolvedToken := strings.TrimSpace(token)
	if resolvedToken == "" {
		resolvedToken = strings.TrimSpace(os.Getenv("OPENSCA_SCM_TOKEN"))
	}
	if resolvedToken == "" {
		return env
	}
	if u, err := url.Parse(repoURL); err != nil || strings.ToLower(u.Scheme) != "https" {
		// 非 https 不注入凭据，避免明文泄露令牌
		return env
	}
	resolvedUser := strings.TrimSpace(username)
	if resolvedUser == "" {
		resolvedUser = strings.TrimSpace(os.Getenv("OPENSCA_SCM_USERNAME"))
	}
	if resolvedUser == "" {
		resolvedUser = "oauth2"
	}
	header := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(resolvedUser+":"+resolvedToken))
	env = append(env,
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0="+header,
	)
	return env
}

// ---- 安全解包 ----

// safeJoin 把压缩包成员名解析到 destDir 内；越界（../绝对路径）返回错误。
func safeJoin(destDir, memberName, kind string) (string, error) {
	cleaned := strings.ReplaceAll(memberName, "\\", "/")
	if cleaned == "" {
		return "", fmt.Errorf("Unsafe %s member path: %s", kind, memberName)
	}
	if strings.HasPrefix(cleaned, "/") || filepath.IsAbs(memberName) {
		return "", fmt.Errorf("Unsafe %s member path: %s", kind, memberName)
	}
	target := filepath.Join(destDir, filepath.FromSlash(cleaned))
	rel, err := filepath.Rel(destDir, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("Unsafe %s member path: %s", kind, memberName)
	}
	return target, nil
}

var errNotTar = errors.New("not a tar archive")

// extractArchive 解包 zip/jar/war/tar(.gz/.tgz)/7z（统一做路径穿越与符号链接校验）。
// 解包后目录为空 → 报错（防止 0 发现被误读成"很干净"）；单顶层目录 → 返回该目录。
func extractArchive(archivePath, destDir string) (string, error) {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	name := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(name, ".7z"):
		if err := extract7z(archivePath, destDir); err != nil {
			return "", err
		}
	case strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".jar") || strings.HasSuffix(name, ".war"):
		if err := extractZip(archivePath, destDir); err != nil {
			return "", err
		}
	case strings.HasSuffix(name, ".tar") || strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz") || strings.HasSuffix(name, ".gz"):
		if err := extractTar(archivePath, destDir); err != nil {
			if errors.Is(err, errNotTar) {
				// 与 Python 一致：不是合法 tar（如裸 .gz）时按原始文件扫描
				return archivePath, nil
			}
			return "", err
		}
	default:
		return archivePath, nil
	}
	hasFile := false
	_ = filepath.WalkDir(destDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr == nil && !d.IsDir() {
			hasFile = true
		}
		return nil
	})
	if !hasFile {
		return "", fmt.Errorf("制品解压后为空: %s —— 拒绝扫描空目录（0 条发现会被误读成很干净）", filepath.Base(archivePath))
	}
	entries, err := os.ReadDir(destDir)
	if err == nil && len(entries) == 1 && entries[0].IsDir() {
		return filepath.Join(destDir, entries[0].Name()), nil
	}
	return destDir, nil
}

const (
	maxExtractFiles      = 100000
	maxExtractTotalBytes = int64(2 << 30) // 2GB 解压后总大小上限，防压缩炸弹
)

func copyWithExtractLimit(dst io.Writer, src io.Reader, written *int64) error {
	remaining := maxExtractTotalBytes - *written
	if remaining < 0 {
		return fmt.Errorf("解压后总大小超过上限（%d bytes）", maxExtractTotalBytes)
	}
	n, err := io.Copy(dst, io.LimitReader(src, remaining+1))
	if err != nil {
		return err
	}
	*written += n
	if *written > maxExtractTotalBytes {
		return fmt.Errorf("解压后总大小超过上限（%d bytes）", maxExtractTotalBytes)
	}
	return nil
}

func extractZip(archivePath, destDir string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("制品不是有效的 zip 包: %s（%v）", filepath.Base(archivePath), err)
	}
	defer zr.Close()
	var written int64
	fileCount := 0
	for _, f := range zr.File {
		target, err := safeJoin(destDir, f.Name, "zip")
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Unsafe zip member path: %s（拒绝符号链接成员）", f.Name)
		}
		fileCount++
		if fileCount > maxExtractFiles {
			return fmt.Errorf("zip 文件数超过上限（%d）", maxExtractFiles)
		}
		if f.UncompressedSize64 > uint64(maxExtractTotalBytes-written) {
			return fmt.Errorf("zip 解压后总大小超过上限（%d bytes）", maxExtractTotalBytes)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		copyErr := copyWithExtractLimit(dst, rc, &written)
		closeErr := dst.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

// extract7z 用纯 Go 7z 读取器解包（LZMA/LZMA2/Deflate/BZip2/PPMd 等），
// 与 zip/tar 同口径拒绝路径穿越和符号链接成员。
func extract7z(archivePath, destDir string) error {
	zr, err := sevenzip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("制品不是有效的 7z 包: %s（%v）", filepath.Base(archivePath), err)
	}
	defer zr.Close()
	var written int64
	fileCount := 0
	for _, f := range zr.File {
		target, err := safeJoin(destDir, f.Name, "7z")
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Unsafe 7z member path: %s（拒绝符号链接成员）", f.Name)
		}
		fileCount++
		if fileCount > maxExtractFiles {
			return fmt.Errorf("7z 文件数超过上限（%d）", maxExtractFiles)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		copyErr := copyWithExtractLimit(dst, rc, &written)
		closeErr := dst.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func extractTar(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	buffered := bufio.NewReader(f)
	var reader io.Reader = buffered
	magic, _ := buffered.Peek(2)
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(buffered)
		if err != nil {
			return errNotTar
		}
		defer gz.Close()
		reader = gz
	}
	tr := tar.NewReader(reader)
	var written int64
	fileCount := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errNotTar
		}
		target, err := safeJoin(destDir, hdr.Name, "tar")
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			fileCount++
			if fileCount > maxExtractFiles {
				return fmt.Errorf("tar 文件数超过上限（%d）", maxExtractFiles)
			}
			if hdr.Size > maxExtractTotalBytes-written {
				return fmt.Errorf("tar 解压后总大小超过上限（%d bytes）", maxExtractTotalBytes)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			copyErr := copyWithExtractLimit(dst, tr, &written)
			closeErr := dst.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("Unsafe tar member path: %s（拒绝链接成员）", hdr.Name)
		default:
			// 其它类型（xattr/PAX 等）忽略
		}
	}
	return nil
}

// ---- 请求字段读取（任务请求是 map[string]any，数字可能是 json.Number）----

func reqString(m map[string]any, key, fallback string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		return fmt.Sprint(t)
	}
}

func reqFloat(m map[string]any, key string, fallback float64) float64 {
	raw, ok := m[key]
	if !ok || raw == nil {
		return fallback
	}
	switch v := raw.(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case json.Number:
		if f, err := v.Float64(); err == nil {
			return f
		}
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return f
		}
	}
	return fallback
}

func reqBool(m map[string]any, key string, fallback bool) bool {
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
		return fallback
	case json.Number:
		if b, err := strconv.ParseBool(t.String()); err == nil {
			return b
		}
		if f, err := t.Float64(); err == nil {
			return f != 0
		}
	case float64:
		return t != 0
	case int:
		return t != 0
	}
	return fallback
}

func reqStringList(m map[string]any, key string) ([]string, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false
	}
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case []string:
		return t, true
	default:
		return nil, false
	}
}
