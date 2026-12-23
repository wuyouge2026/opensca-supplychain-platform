package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 本文件补充 Phase 2b 的外部/内置引擎：
//   - secret_engine.py      内置正则敏感信息扫描
//   - provenance_engine.py  来源证明/签名元数据检查
//   - trivy_engine.scan_config + cli/scan_engine._has_iac_files  IaC/镜像配置合规
//   - jelly_engine.py       Jelly 调用图匹配（matches-file JSON）

// ---- Secret 引擎 ----

type secretPattern struct {
	id       string
	title    string
	pattern  *regexp.Regexp
	severity string
}

var secretPatterns = []secretPattern{
	{"SECRET-AWS-ACCESS-KEY", "AWS Access Key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "high"},
	{"SECRET-PRIVATE-KEY", "私钥文件内容", regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----`), "critical"},
	{"SECRET-GITHUB-TOKEN", "GitHub Token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`), "high"},
	{"SECRET-GENERIC-API-KEY", "疑似 API Key", regexp.MustCompile(`(?i)(api[_-]?key|secret|token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]`), "medium"},
}

var secretIgnoredDirs = map[string]bool{
	".git": true, "node_modules": true, "dist": true, "build": true, "__pycache__": true, ".venv": true,
}

var secretSuffixes = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true, ".java": true, ".go": true, ".rs": true,
	".php": true, ".env": true, ".yaml": true, ".yml": true, ".json": true, ".toml": true, ".ini": true,
	".conf": true, ".txt": true, ".md": true, ".properties": true,
}

func pathHasIgnoredPart(path string, ignored map[string]bool) bool {
	normalized := strings.ReplaceAll(path, "\\", "/")
	for _, part := range strings.Split(normalized, "/") {
		if ignored[part] {
			return true
		}
	}
	return false
}

func secretTextFiles(projectPath string) []string {
	info, err := os.Stat(projectPath)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		return []string{projectPath}
	}
	files := []string{}
	_ = filepath.WalkDir(projectPath, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != projectPath && secretIgnoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		// Python 检查 path.parts 全部组件（含项目路径自身的父级目录）
		if pathHasIgnoredPart(path, secretIgnoredDirs) {
			return nil
		}
		name := d.Name()
		ext := strings.ToLower(filepath.Ext(name))
		// Python Path(".env").suffix == ""，但 name.startswith(".env") 会纳入
		if ext == ".env" {
			ext = ""
		}
		if secretSuffixes[ext] || strings.HasPrefix(name, ".env") {
			files = append(files, path)
		}
		return nil
	})
	return files
}

// RunSecretScan 执行内置正则敏感信息扫描（对齐 SecretEngine.scan）。
func RunSecretScan(projectPath string) []map[string]any {
	findings := []map[string]any{}
	for _, path := range secretTextFiles(projectPath) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		for idx, line := range lines {
			lineNo := idx + 1
			for _, sp := range secretPatterns {
				if sp.pattern.MatchString(line) {
					findings = append(findings, map[string]any{
						"id":          sp.id,
						"title":       sp.title,
						"description": fmt.Sprintf("在 %s:%d 发现疑似敏感信息。", path, lineNo),
						"severity":    sp.severity,
						"file_path":   path,
						"line":        lineNo,
						"secret_type": sp.id,
						"source":      "secret-builtin",
					})
					break
				}
			}
		}
	}
	return findings
}

// ---- Provenance 引擎 ----

var provenanceNames = map[string]bool{
	"slsa-provenance.json": true,
	"provenance.json":      true,
	"attestation.json":     true,
	"cosign.bundle":        true,
	"intoto.jsonl":         true,
	"in-toto.jsonl":        true,
}

// pyTruthy 模拟 Python 真值判断（用于 JSON 解析后的 any 值）。
func pyTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case int:
		return t != 0
	case int64:
		return t != 0
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	default:
		return true
	}
}

func provenanceHasSubject(data any) bool {
	doc, ok := data.(map[string]any)
	if !ok {
		return false
	}
	if pyTruthy(doc["subject"]) {
		return true
	}
	if predicate, ok := doc["predicate"].(map[string]any); ok {
		return pyTruthy(predicate["subject"]) || pyTruthy(predicate["materials"])
	}
	return pyTruthy(doc["materials"])
}

// RunProvenanceScan 检查来源证明/签名元数据（对齐 ProvenanceEngine.scan）。
func RunProvenanceScan(projectPath string) []map[string]any {
	base := projectPath
	if info, err := os.Stat(projectPath); err == nil && !info.IsDir() {
		base = filepath.Dir(projectPath)
	}
	found := []string{}
	_ = filepath.WalkDir(base, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if provenanceNames[strings.ToLower(d.Name())] {
			found = append(found, path)
		}
		return nil
	})
	findings := []map[string]any{}
	if len(found) == 0 {
		return append(findings, map[string]any{
			"id":          "PROVENANCE-MISSING",
			"title":       "缺少来源证明或签名元数据",
			"description": "未发现 SLSA provenance、in-toto attestations 或 cosign bundle。",
			"severity":    "medium",
			"file_path":   "",
			"source":      "provenance",
		})
	}
	for _, path := range found {
		if strings.ToLower(filepath.Ext(path)) != ".json" {
			// cosign.bundle / intoto.jsonl 等非 JSON 载体：空文件不能当作有效来源证明。
			if info, err := os.Stat(path); err != nil || info.Size() == 0 {
				findings = append(findings, map[string]any{
					"id": "PROVENANCE-INVALID", "title": "来源证明为空或不可读",
					"description": path + " 为空文件，不能作为来源证明。",
					"severity": "low", "file_path": path, "source": "provenance",
				})
			}
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			findings = append(findings, map[string]any{
				"id": "PROVENANCE-INVALID", "title": "来源证明 JSON 无法解析",
				"description": path + " 不是合法 JSON，无法用于交付审计。",
				"severity":    "low", "file_path": path, "source": "provenance",
			})
			continue
		}
		var parsed any
		if json.Unmarshal(data, &parsed) != nil {
			findings = append(findings, map[string]any{
				"id": "PROVENANCE-INVALID", "title": "来源证明 JSON 无法解析",
				"description": path + " 不是合法 JSON，无法用于交付审计。",
				"severity":    "low", "file_path": path, "source": "provenance",
			})
			continue
		}
		if !provenanceHasSubject(parsed) {
			findings = append(findings, map[string]any{
				"id": "PROVENANCE-SUBJECT-MISSING", "title": "来源证明缺少 subject",
				"description": path + " 未包含 subject/材料摘要，无法绑定构建产物。",
				"severity":    "low", "file_path": path, "source": "provenance",
			})
		}
	}
	return findings
}

// ---- IaC / trivy config ----

var iacSkipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".venv": true, "vendor": true, "dist": true,
	"build": true, "__pycache__": true, ".mypy_cache": true, ".pytest_cache": true,
}

// HasIACFiles 预检项目里是否存在 IaC/镜像配置文件（对齐 scan_engine._has_iac_files）。
func HasIACFiles(projectPath string, maxFiles int) bool {
	if maxFiles <= 0 {
		maxFiles = 2000
	}
	info, err := os.Stat(projectPath)
	if err != nil || !info.IsDir() {
		return false
	}
	scanned := 0
	result := false
	_ = filepath.WalkDir(projectPath, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != projectPath && iacSkipDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		scanned++
		if scanned > maxFiles {
			return filepath.SkipAll
		}
		lower := strings.ToLower(d.Name())
		if lower == "dockerfile" || lower == "containerfile" || strings.HasSuffix(lower, ".dockerfile") {
			result = true
			return filepath.SkipAll
		}
		if strings.HasSuffix(lower, ".tf") || strings.HasSuffix(lower, ".tfvars") {
			result = true
			return filepath.SkipAll
		}
		if strings.HasPrefix(lower, "docker-compose") && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
			result = true
			return filepath.SkipAll
		}
		if strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") {
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			head := make([]byte, 4096)
			n, _ := io.ReadFull(f, head)
			f.Close()
			text := string(head[:n])
			if strings.Contains(text, "apiVersion:") && strings.Contains(text, "kind:") {
				result = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	return result
}

type trivyConfigOutput struct {
	Results []struct {
		Target            string `json:"Target"`
		Misconfigurations []struct {
			ID          string `json:"ID"`
			Title       string `json:"Title"`
			Severity    string `json:"Severity"`
			Description string `json:"Description"`
			Resolution  string `json:"Resolution"`
			References  []struct {
				URL string `json:"URL"`
			} `json:"References"`
		} `json:"Misconfigurations"`
	} `json:"Results"`
}

// RunTrivyConfig 执行 `trivy config` 并解析 misconfigurations（对齐 TrivyEngine.scan_config）。
func RunTrivyConfig(ctx context.Context, bin, target, cacheDir string, timeout time.Duration) ([]map[string]any, error) {
	if strings.TrimSpace(bin) == "" {
		return nil, fmt.Errorf("未配置 trivy 路径")
	}
	args := []string{"config", "--format", "json", "--quiet"}
	if cacheDir != "" {
		args = append(args, "--cache-dir", cacheDir)
	}
	args = append(args, target)
	stdout, _, code, err := execTool(ctx, timeout, bin, args)
	if err != nil {
		return nil, fmt.Errorf("trivy config 执行失败: %w", err)
	}
	if len(strings.TrimSpace(string(stdout))) == 0 {
		if code != 0 {
			return nil, fmt.Errorf("trivy config 执行失败（退出码 %d，无输出）", code)
		}
		return []map[string]any{}, nil
	}
	return ParseTrivyConfigOutput(stdout)
}

// ParseTrivyConfigOutput 解析 `trivy config --format json` 输出（对齐 TrivyEngine.scan_config 解析段）。
func ParseTrivyConfigOutput(stdout []byte) ([]map[string]any, error) {
	var doc trivyConfigOutput
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return nil, fmt.Errorf("trivy config 输出无法解析: %w", err)
	}
	sevMap := map[string]string{
		"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info",
	}
	findings := []map[string]any{}
	for _, result := range doc.Results {
		for _, mis := range result.Misconfigurations {
			if mis.ID == "" {
				continue
			}
			sevUpper := strings.ToUpper(mis.Severity)
			severity, ok := sevMap[sevUpper]
			if !ok {
				if mis.Severity == "" {
					severity = "medium"
				} else {
					severity = strings.ToLower(mis.Severity)
				}
			}
			title := mis.Title
			if title == "" {
				title = mis.ID
			}
			desc := mis.Description
			if desc == "" {
				desc = mis.Title
			}
			refs := []string{}
			for _, ref := range mis.References {
				if ref.URL != "" {
					refs = append(refs, ref.URL)
				}
			}
			if len(refs) > 3 {
				refs = refs[:3]
			}
			findings = append(findings, map[string]any{
				"rule_id":        "misconfig." + mis.ID,
				"title":          title,
				"severity":       severity,
				"component_name": result.Target,
				"description":    truncateRunes(desc, 500),
				"recommendation": truncateRunes(mis.Resolution, 300),
				"source":         "trivy-config",
				"references":     refs,
			})
		}
	}
	return findings, nil
}

// ConvertMisconfigFindings 对齐 MisconfigStage.merge 的 Finding 构造。
func ConvertMisconfigFindings(items []map[string]any) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, m := range items {
		f := NewFinding()
		f.RuleID = getStr(m, "rule_id", "")
		f.RuleName = getStr(m, "title", "")
		f.Category = "misconfig"
		f.Severity = getStr(m, "severity", "medium")
		f.Description = getStr(m, "description", "")
		f.Recommendation = getStr(m, "recommendation", "")
		f.ComponentName = getStr(m, "component_name", "")
		f.ExtraData = map[string]any{
			"source":     getStr(m, "source", ""),
			"references": getStrSlice(m, "references"),
		}
		findings = append(findings, f)
	}
	return findings
}

// ---- Jelly ----

// JellyRunResult 是 RunJelly 的结果；Degradation 非空表示需要登记降级（ran 仍为 true、0 发现）。
type JellyRunResult struct {
	Items       []map[string]any
	Degradation string
}

// RunJelly 执行 Jelly CLI 并解析 matches-file（对齐 JellyEngine.scan / _parse_matches）。
func RunJelly(ctx context.Context, bin, vulnsPath, target string, timeout time.Duration) (JellyRunResult, error) {
	if strings.TrimSpace(vulnsPath) == "" {
		return JellyRunResult{}, fmt.Errorf("Jelly 漏洞模式文件未设置")
	}
	if info, err := os.Stat(vulnsPath); err != nil || info.IsDir() {
		return JellyRunResult{}, fmt.Errorf("Jelly 漏洞模式文件不存在: %s", vulnsPath)
	}
	tmp, err := os.CreateTemp("", "*_jelly_matches.json")
	if err != nil {
		return JellyRunResult{}, fmt.Errorf("创建 Jelly 输出临时文件失败: %w", err)
	}
	matchesPath := tmp.Name()
	tmp.Close()
	defer os.Remove(matchesPath)

	timeoutSec := 300
	if timeout > 0 {
		timeoutSec = int(timeout / time.Second)
	}
	args := []string{
		"--vulnerabilities", vulnsPath,
		"--matches-file", matchesPath,
		"--timeout", strconv.Itoa(timeoutSec),
		"--ignore-dependencies",
		target,
	}
	if _, _, _, err := execTool(ctx, timeout, bin, args); err != nil {
		return JellyRunResult{}, fmt.Errorf("Jelly 扫描失败: %w", err)
	}
	data, err := os.ReadFile(matchesPath)
	if err != nil {
		return JellyRunResult{}, nil // 文件不存在：无匹配（与 Python 一致）
	}
	return ParseJellyMatches(string(data)), nil
}

// ParseJellyMatches 解析 Jelly matches-file JSON（对齐 JellyEngine._parse_matches）。
func ParseJellyMatches(matchesData string) JellyRunResult {
	trimmed := strings.TrimSpace(matchesData)
	if trimmed == "" {
		return JellyRunResult{Items: []map[string]any{}, Degradation: "Jelly 调用图分析无输出（进程未正常完成），本次 JS/TS 暴露分析结果缺失"}
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return JellyRunResult{Items: []map[string]any{}, Degradation: "Jelly 输出无法解析为 JSON，本次 JS/TS 暴露分析结果缺失"}
	}
	matches, ok := parsed.(map[string]any)
	if !ok {
		return JellyRunResult{Items: []map[string]any{}}
	}
	findings := []map[string]any{}
	// 按 key 排序保证输出确定（Python dict 保持文件顺序；JSON 对象顺序在两边都不影响集合语义）
	for _, vulnID := range sortedMapKeys(matches) {
		rawLocations := matches[vulnID]
		locations := []string{}
		switch list := rawLocations.(type) {
		case []any:
			for _, item := range list {
				if s, ok := item.(string); ok {
					locations = append(locations, s)
				} else {
					locations = append(locations, fmt.Sprint(item))
				}
			}
		case []string:
			locations = list
		default:
			continue
		}
		if len(locations) == 0 {
			continue
		}
		isCVE := strings.HasPrefix(vulnID, "CVE-")
		fileName := ""
		if locations[0] != "" {
			fileName = strings.SplitN(locations[0], ":", 2)[0]
		}
		description := fmt.Sprintf("Jelly 检测到 %s 模式匹配，共 %d 处", vulnID, len(locations))
		severity := "medium"
		cvss := 5.0
		if isCVE {
			description = fmt.Sprintf("Jelly 在 %d 个位置检测到 %s 匹配", len(locations), vulnID)
			severity = "high"
			cvss = 7.0
		}
		findings = append(findings, map[string]any{
			"id":          vulnID,
			"title":       "Jelly: " + vulnID,
			"description": description,
			"severity":    severity,
			"cvss_score":  cvss,
			"vuln_id":     vulnID,
			"locations":   locations,
			"match_count": len(locations),
			"file_name":   fileName,
			"source":      "jelly",
		})
	}
	return JellyRunResult{Items: findings}
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}
