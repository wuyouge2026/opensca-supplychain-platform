package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// 本文件是 Python core/rules/component_lifecycle.py 的 Go 移植（LIFECYCLE-001，
// priority=45，位于 VersionPolicyRule 之后、LicenseCompatibilityRule 之前）。
// 仅在 ScanEngine.enable_lifecycle_check=true 时注册。

type eolEntry struct {
	Ecosystem      string `json:"ecosystem"`
	Package        string `json:"package"`
	MaxSafeVersion string `json:"max_safe_version"`
	EolDate        string `json:"eol_date"`
	Reason         string `json:"reason"`
}

var builtinEOLDB = []eolEntry{
	// Python
	{"pypi", "django", "3.2.0", "2024-04", "Django 3.2 LTS 已结束支持"},
	{"pypi", "flask", "2.3.0", "2024-10", "Flask 2.x 系列已停止安全更新"},
	{"pypi", "python-dateutil", "2.8.2", "2023-11", "python-dateutil 已归档，无新版本"},
	{"pypi", "numpy", "1.24.0", "2024-06", "NumPy 1.24 以下版本不再接收安全更新"},
	{"pypi", "pillow", "10.0.0", "2024-07", "Pillow 10 以下版本有已知漏洞"},
	{"pypi", "cryptography", "38.0.0", "2023-09", "cryptography 38 以下不支持"},
	{"pypi", "requests", "2.31.0", "2024-06", "requests 2.31 以下需要安全更新"},
	{"pypi", "urllib3", "1.26.18", "2024-01", "urllib3 1.x 已结束支持"},
	{"pypi", "setuptools", "58.0.0", "2023-12", "setuptools 58.x 以下已弃用"},
	// JavaScript/Node.js
	{"npm", "lodash", "4.17.21", "2024-06", "lodash 4.x 不再积极维护"},
	{"npm", "request", "0.0.0", "2023-02", "request 包已正式弃用，不再维护"},
	{"npm", "moment", "2.29.4", "2023-09", "Moment.js 已进入维护模式，推荐使用 Day.js"},
	{"npm", "express", "4.18.0", "2024-12", "Express 4.x 即将停止安全更新"},
	{"npm", "node-fetch", "2.7.0", "2024-06", "node-fetch 2.x 已结束支持"},
	{"npm", "axios", "0.27.0", "2024-03", "axios 0.x 系列不再维护"},
	// Java/Maven
	{"maven", "log4j-core", "2.17.0", "2023-08", "Log4j 2.17.0 以下版本存在 Log4Shell 漏洞"},
	{"maven", "log4j-api", "2.17.0", "2023-08", "Log4j 2.17.0 以下版本存在漏洞"},
	{"maven", "commons-logging", "1.2.0", "2023-01", "commons-logging 已不再活跃维护"},
	{"maven", "junit", "4.13.2", "2024-06", "JUnit 4 已结束支持，建议迁移至 JUnit 5"},
	// Go
	{"golang", "golang.org/x/net", "0.17.0", "2024-06", "golang.org/x/net 旧版本有安全漏洞"},
	// Rust
	{"cargo", "time", "0.3.0", "2023-12", "time 0.2.x 存在高危漏洞 CVE-2023-26444"},
	{"cargo", "openssl-sys", "0.9.80", "2024-03", "OpenSSL 1.1.1 已结束支持"},
}

// LoadEOLDB 加载 EOL 表：未配置/不存在/解析失败/非数组 → 回落内置表；
// 文件可读且为 JSON 数组（含空数组）→ 以文件为准（对齐 _load_eol_db_file）。
func LoadEOLDB(path string) []eolEntry {
	if strings.TrimSpace(path) == "" {
		return builtinEOLDB
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return builtinEOLDB
	}
	var parsed any
	if json.Unmarshal(data, &parsed) != nil {
		return builtinEOLDB
	}
	list, ok := parsed.([]any)
	if !ok {
		return builtinEOLDB
	}
	entries := make([]eolEntry, 0, len(list))
	for _, raw := range list {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		entries = append(entries, eolEntry{
			Ecosystem:      getStr(m, "ecosystem", ""),
			Package:        getStr(m, "package", ""),
			MaxSafeVersion: getStr(m, "max_safe_version", ""),
			EolDate:        getStr(m, "eol_date", ""),
			Reason:         getStr(m, "reason", ""),
		})
	}
	return entries
}

var reDigits = regexp.MustCompile(`\d+`)

// versionLessThan 简单数字段版本比较（对齐 _version_less_than）。
func versionLessThan(v1, v2 string) bool {
	parse := func(v string) []int {
		parts := reDigits.FindAllString(v, -1)
		out := make([]int, 0, len(parts))
		for _, p := range parts {
			n, _ := strconv.Atoi(p)
			out = append(out, n)
		}
		return out
	}
	p1, p2 := parse(v1), parse(v2)
	maxLen := len(p1)
	if len(p2) > maxLen {
		maxLen = len(p2)
	}
	for len(p1) < maxLen {
		p1 = append(p1, 0)
	}
	for len(p2) < maxLen {
		p2 = append(p2, 0)
	}
	for i := 0; i < maxLen; i++ {
		if p1[i] != p2[i] {
			return p1[i] < p2[i]
		}
	}
	return false
}

func lifecyclePackageMatches(pkgName, pattern string) bool {
	pkg := strings.ToLower(strings.TrimSpace(pkgName))
	pat := strings.ToLower(strings.TrimSpace(pattern))
	return pkg == pat || strings.HasPrefix(pkg, pat)
}

// DetectLifecycleEcosystem 对齐 _detect_ecosystem：purl 优先，其次语言映射。
func DetectLifecycleEcosystem(language, purl string) string {
	if strings.HasPrefix(purl, "pkg:") {
		first := strings.SplitN(purl, "/", 2)[0]
		if idx := strings.Index(first, ":"); idx >= 0 {
			if t := first[idx+1:]; t != "" {
				return t
			}
		}
	}
	ecoMap := map[string]string{
		"python": "pypi", "javascript": "npm", "typescript": "npm", "js": "npm", "ts": "npm",
		"java": "maven", "golang": "golang", "rust": "cargo", "ruby": "gem", "php": "packagist",
		"dotnet": "nuget", "csharp": "nuget",
	}
	if eco, ok := ecoMap[strings.ToLower(language)]; ok {
		return eco
	}
	return "generic"
}

func matchEOLDB(db []eolEntry, comp Component) *eolEntry {
	ecosystem := DetectLifecycleEcosystem(comp.Language, comp.Purl)
	for i := range db {
		entry := &db[i]
		if entry.Ecosystem != ecosystem {
			continue
		}
		if !lifecyclePackageMatches(comp.Name, entry.Package) {
			continue
		}
		if versionLessThan(comp.Version, entry.MaxSafeVersion) {
			return entry
		}
	}
	return nil
}

// AnalyzeComponentLifecycle 对齐 ComponentLifecycleRule.analyze（不含 libraries.io API）。
func AnalyzeComponentLifecycle(comp Component, db []eolEntry) []Finding {
	findings := []Finding{}
	if comp.Name == "" || comp.Version == "" {
		return findings
	}
	if entry := matchEOLDB(db, comp); entry != nil {
		f := NewFinding()
		f.RuleID = "LIFECYCLE-EOL"
		f.RuleName = "组件已停服"
		f.Category = "vulnerability"
		f.Severity = "medium"
		f.Description = "组件 " + comp.Name + "@" + comp.Version + " 已停止安全更新 （" + entry.EolDate + "）: " + entry.Reason
		f.Recommendation = "升级 " + comp.Name + " 到 " + entry.MaxSafeVersion + " 或更高版本"
		f.ComponentName = comp.Name
		f.ComponentVersion = comp.Version
		f.ExtraData = map[string]any{
			"base_score":       60,
			"eol_date":         entry.EolDate,
			"max_safe_version": entry.MaxSafeVersion,
			"lifecycle_status": "eol",
			"category":         "lifecycle",
		}
		findings = append(findings, f)
	}
	if strings.HasPrefix(comp.Version, "0.") && len(comp.Version) > 3 {
		f := NewFinding()
		f.RuleID = "LIFECYCLE-ALPHA"
		f.RuleName = "组件处于早期版本"
		f.Category = "code_quality"
		f.Severity = "low"
		f.Description = "组件 " + comp.Name + "@" + comp.Version + " 处于 0.x 早期开发阶段，API 可能不稳定"
		f.Recommendation = "评估是否可升级到 1.x 稳定版本"
		f.ComponentName = comp.Name
		f.ComponentVersion = comp.Version
		f.ExtraData = map[string]any{
			"base_score":       20,
			"lifecycle_status": "alpha",
			"category":         "lifecycle",
		}
		findings = append(findings, f)
	}
	return findings
}

// lifecycleEOLDBPath 解析规则目录下的 eol-db.json 路径（不存在时 LoadEOLDB 回落内置表）。
func lifecycleEOLDBPath(rulesDir string) string {
	if strings.TrimSpace(rulesDir) == "" {
		return ""
	}
	return filepath.Join(rulesDir, "eol-db.json")
}
