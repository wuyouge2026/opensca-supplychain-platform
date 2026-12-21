package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// 本文件是 Python core/engines/iast_engine.py 与 fuzzing_engine.py 的 Go 移植：
// 优先读取外部报告（IAST JSON / fuzzing 崩溃报告 JSON），未提供或为空时退化为
// 内置启发式检查并返回降级原因（由调用方登记，不静默）。

// ---- IAST ----

var iastIgnoredDirs = map[string]bool{".git": true, "node_modules": true, "dist": true, "build": true, "__pycache__": true}

var iastSuffixes = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true, ".java": true, ".go": true,
	".env": true, ".yaml": true, ".yml": true, ".json": true, ".ini": true, ".conf": true,
}

func iastNormalizeSeverity(v any) string {
	text := strings.ToLower(pyStringOr(v, "medium"))
	switch text {
	case "critical", "high", "medium", "low", "info":
		return text
	case "严重":
		return "critical"
	case "高危":
		return "high"
	case "中危":
		return "medium"
	case "低危":
		return "low"
	default:
		return "medium"
	}
}

func getOrFallback(m map[string]any, key string, fallback any) any {
	if v, ok := m[key]; ok && v != nil {
		return v
	}
	return fallback
}

func truthyOr(v any, fallback string) string {
	if pyTruthy(v) {
		return pyString(v)
	}
	return fallback
}

// ParseIASTReport 解析 IAST JSON 报告（对齐 IASTEngine._parse_report）。
func ParseIASTReport(data []byte) []map[string]any {
	findings := []map[string]any{}
	var parsed any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return findings
	}
	var rawList []any
	switch t := parsed.(type) {
	case []any:
		rawList = t
	case map[string]any:
		if list, ok := t["findings"].([]any); ok {
			rawList = list
		}
	}
	for _, raw := range rawList {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id := truthyOr(item["id"], truthyOr(item["rule_id"], "IAST-UNKNOWN"))
		title := truthyOr(item["title"], truthyOr(item["name"], "IAST runtime finding"))
		severityRaw := item["severity"]
		if !pyTruthy(severityRaw) && severityRaw != "" {
			severityRaw = "medium"
		}
		var evidence any = map[string]any{}
		if v, ok := item["evidence"].(map[string]any); ok && v != nil {
			evidence = v
		}
		endpoint := getStr(item, "endpoint", "")
		if _, exists := item["endpoint"]; !exists {
			endpoint = getStr(item, "url", "")
		}
		filePath := getStr(item, "file_path", "")
		if _, exists := item["file_path"]; !exists {
			filePath = getStr(item, "path", "")
		}
		findings = append(findings, map[string]any{
			"id":          id,
			"title":       title,
			"description": getStr(item, "description", ""),
			"severity":    iastNormalizeSeverity(severityRaw),
			"category":    getStr(item, "category", "runtime_security"),
			"endpoint":    endpoint,
			"file_path":   filePath,
			"evidence":    evidence,
			"source":      getStr(item, "source", "iast"),
		})
	}
	return findings
}

func iastTextFiles(projectPath string) []string {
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
			if path != projectPath && iastIgnoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if pathHasIgnoredPart(path, iastIgnoredDirs) {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".env" {
			ext = ""
		}
		if iastSuffixes[ext] || strings.HasPrefix(d.Name(), ".env") {
			files = append(files, path)
		}
		return nil
	})
	return files
}

func iastBuiltinScan(projectPath string) []map[string]any {
	findings := []map[string]any{}
	for _, path := range iastTextFiles(projectPath) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lower := strings.ToLower(string(data))
		if strings.Contains(lower, "debug = true") || strings.Contains(lower, "debug=true") {
			findings = append(findings, map[string]any{
				"id":          "IAST-RUNTIME-DEBUG",
				"title":       "运行时调试模式疑似开启",
				"description": "配置中出现 debug=true，生产环境可能泄露敏感运行时信息。",
				"severity":    "medium",
				"category":    "runtime_security",
				"file_path":   path,
				"evidence":    map[string]any{"pattern": "debug=true"},
				"source":      "iast-heuristic",
				"confidence":  "low",
			})
		}
		if strings.Contains(lower, "flask_debug") || strings.Contains(lower, "werkzeug_debug_pin") {
			findings = append(findings, map[string]any{
				"id":          "IAST-FLASK-DEBUG",
				"title":       "Flask 调试运行时暴露风险",
				"description": "检测到 Flask/Werkzeug 调试相关配置。",
				"severity":    "high",
				"category":    "runtime_security",
				"file_path":   path,
				"evidence":    map[string]any{"pattern": "flask debug"},
				"source":      "iast-heuristic",
				"confidence":  "low",
			})
		}
	}
	return findings
}

// RunIASTScan 执行 IAST 结果接入或内置启发式检查（对齐 IASTEngine.scan）。
// degradation 非空表示退化为启发式检查（无运行期报告），由调用方登记。
func RunIASTScan(projectPath, reportPath string) (items []map[string]any, degradation string) {
	if reportPath != "" {
		if info, err := os.Stat(reportPath); err == nil && !info.IsDir() {
			data, readErr := os.ReadFile(reportPath)
			if readErr != nil {
				return []map[string]any{}, ""
			}
			return ParseIASTReport(data), ""
		}
	}
	return iastBuiltinScan(projectPath), "未提供 IAST 运行期报告，仅执行内置配置启发式检查（非运行时污点分析）"
}

// ---- Fuzzing ----

var fuzzIgnoredDirs = map[string]bool{".git": true, "node_modules": true, "dist": true, "build": true, "__pycache__": true}

var fuzzManifestNames = []string{"package.json", "go.mod", "pom.xml", "requirements.txt", "pyproject.toml"}

func fuzzingNormalizeSeverity(v any) string {
	text := strings.ToLower(pyStringOr(v, "medium"))
	switch text {
	case "critical", "high", "medium", "low", "info":
		return text
	default:
		return "medium"
	}
}

// ParseFuzzingReport 解析 fuzzing 崩溃报告（对齐 FuzzingEngine._parse_report）。
func ParseFuzzingReport(data []byte) []map[string]any {
	findings := []map[string]any{}
	var parsed any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return findings
	}
	var rawList []any
	switch t := parsed.(type) {
	case []any:
		rawList = t
	case map[string]any:
		if list, ok := t["findings"].([]any); ok {
			rawList = list
		}
	}
	strOr := func(m map[string]any, key, fallback string) string {
		if v, ok := m[key]; ok && v != nil {
			return pyString(v)
		}
		return fallback
	}
	for _, raw := range rawList {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		findings = append(findings, map[string]any{
			"id":          strOr(item, "id", "FUZZ-UNKNOWN"),
			"title":       strOr(item, "title", "Fuzzing finding"),
			"description": strOr(item, "description", ""),
			"severity":    fuzzingNormalizeSeverity(item["severity"]),
			"target":      strOr(item, "target", ""),
			"crash_path":  strOr(item, "crash_path", ""),
			"reproducer":  strOr(item, "reproducer", ""),
			"source":      strOr(item, "source", "fuzzing"),
		})
	}
	return findings
}

func fuzzingCountCorpus(corpusPath string) int {
	if corpusPath == "" {
		return 0
	}
	info, err := os.Stat(corpusPath)
	if err != nil {
		return 0
	}
	if !info.IsDir() {
		return 1
	}
	count := 0
	_ = filepath.WalkDir(corpusPath, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr == nil && !d.IsDir() {
			count++
		}
		return nil
	})
	return count
}

func fuzzingBuiltinScan(projectPath, corpusPath string) []map[string]any {
	findings := []map[string]any{}
	fuzzTargets := []string{}
	info, statErr := os.Stat(projectPath)
	if statErr == nil {
		if !info.IsDir() {
			fuzzTargets = append(fuzzTargets, projectPath)
		} else {
			_ = filepath.WalkDir(projectPath, func(path string, d os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				if d.IsDir() {
					if path != projectPath && fuzzIgnoredDirs[d.Name()] {
						return filepath.SkipDir
					}
					return nil
				}
				if pathHasIgnoredPart(path, fuzzIgnoredDirs) {
					return nil
				}
				name := strings.ToLower(d.Name())
				if strings.Contains(name, "fuzz") || strings.Contains(name, "fuzzer") {
					fuzzTargets = append(fuzzTargets, path)
				}
				return nil
			})
		}
	}
	corpusCount := fuzzingCountCorpus(corpusPath)
	if len(fuzzTargets) > 0 && corpusCount == 0 {
		findings = append(findings, map[string]any{
			"id":          "FUZZ-CORPUS-MISSING",
			"title":       "Fuzzing 目标缺少语料目录",
			"description": "检测到 fuzz/fuzzer 入口，但未配置有效 fuzzing_corpus_path。",
			"severity":    "medium",
			"target":      fuzzTargets[0],
			"crash_path":  "",
			"reproducer":  "",
			"source":      "fuzzing-heuristic",
			"confidence":  "low",
		})
	}
	if len(fuzzTargets) == 0 {
		hasManifest := false
		if statErr == nil {
			if !info.IsDir() {
				for _, name := range fuzzManifestNames {
					if info.Name() == name {
						hasManifest = true
						break
					}
				}
			} else {
				for _, name := range fuzzManifestNames {
					if _, err := os.Stat(filepath.Join(projectPath, name)); err == nil {
						hasManifest = true
						break
					}
				}
			}
		}
		if hasManifest {
			findings = append(findings, map[string]any{
				"id":          "FUZZ-TARGET-MISSING",
				"title":       "未发现 Fuzzing 入口",
				"description": "项目存在依赖清单，但未发现 fuzz/fuzzer 测试入口。",
				"severity":    "low",
				"target":      "",
				"crash_path":  "",
				"reproducer":  "",
				"source":      "fuzzing-heuristic",
				"confidence":  "low",
			})
		}
	}
	return findings
}

// RunFuzzingScan 执行 fuzzing 报告接入或内置入口/语料检查（对齐 FuzzingEngine.scan）。
// degradation 非空表示退化为启发式检查，由调用方登记。
func RunFuzzingScan(projectPath, toolPath, corpusPath string) (items []map[string]any, degradation string) {
	if toolPath != "" {
		if info, err := os.Stat(toolPath); err == nil && !info.IsDir() {
			if data, readErr := os.ReadFile(toolPath); readErr == nil {
				if parsed := ParseFuzzingReport(data); len(parsed) > 0 {
					return parsed, ""
				}
			}
		}
	}
	return fuzzingBuiltinScan(projectPath, corpusPath), "未导入 fuzzing 崩溃报告，仅执行内置 fuzz 入口/语料检查（未做实际变异执行）"
}
