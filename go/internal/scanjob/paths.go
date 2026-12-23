package scanjob

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"opensca/go/internal/guard"
)

// 本文件是 Python core/scan_guard.py 中路径白名单校验的 Go 移植：
// 请求里的工具路径必须落在「允许的工具根目录」内且是可执行文件；
// 只读输入路径（规则/漏洞库/模型等）必须落在「允许的输入根目录」内；
// semgrep_config 拒绝远程 URL（防止绕过出站白名单）。

var toolPathFields = []string{
	"trivy_path", "semgrep_path", "osvscanner_path", "jelly_path",
	"dast_path", "iast_path", "zizmor_path",
}

var modulePathFields = []string{"depreach_path"}

var inputPathFields = []string{
	"custom_rules_path", "cn_vuln_db", "ai_model_path", "jelly_vulns_path",
	// fuzzing_path 是 JSON 崩溃报告路径（不是可执行工具），按只读输入文件校验。
	"fuzzing_path", "iast_report_path", "fuzzing_corpus_path", "fingerprint_db_path",
}

var defaultToolRoots = []string{
	"/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin",
	"/opt/opensca/bin", "/opt/jelly/bin",
}

var defaultInputRoots = []string{
	"/app", "/data", "/models", "/opt/opensca", "/opt/jelly", "/tmp",
}

var defaultModuleRoots = []string{
	"/usr/local/lib/python3.13/site-packages",
	"/usr/local/lib/python3.12/site-packages",
	"/usr/local/lib/python3.11/site-packages",
	"/usr/lib/python3/dist-packages",
	"/app",
}

func envPathList(name string) []string {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return nil
	}
	// Python 支持 ; , 以及 os.pathsep 分隔。
	raw = strings.ReplaceAll(raw, ";", ",")
	if os.PathListSeparator != ';' {
		raw = strings.ReplaceAll(raw, string(os.PathListSeparator), ",")
	}
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func realPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	// 对齐 Python os.path.realpath：路径末尾可能尚不存在（如规则目录），
	// 对最长已存在前缀做符号链接解析，再拼回剩余部分。
	suffix := []string{}
	cur := abs
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return resolved
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

// resolveRoots 把配置根目录规整为真实绝对路径，并追加当前工作目录（便于本地运行，与 Python 一致）。
func resolveRoots(configured, defaults []string) []string {
	entries := configured
	if len(entries) == 0 {
		entries = defaults
	}
	entries = append(append([]string{}, entries...), ".")
	seen := map[string]bool{}
	roots := []string{}
	for _, entry := range entries {
		resolved := realPath(entry)
		if !seen[resolved] {
			seen[resolved] = true
			roots = append(roots, resolved)
		}
	}
	return roots
}

func allowedToolRoots() []string {
	return resolveRoots(envPathList("OPENSCA_TOOL_ROOTS"), defaultToolRoots)
}

func allowedInputRoots() []string {
	return resolveRoots(envPathList("OPENSCA_INPUT_ROOTS"), defaultInputRoots)
}

func allowedModuleRoots() []string {
	return resolveRoots(envPathList("OPENSCA_MODULE_ROOTS"), defaultModuleRoots)
}

func assertWithin(path string, roots []string, message string) error {
	for _, root := range roots {
		if path == root {
			return nil
		}
		prefix := root
		if !strings.HasSuffix(prefix, string(filepath.Separator)) {
			prefix += string(filepath.Separator)
		}
		if strings.HasPrefix(path, prefix) {
			return nil
		}
	}
	return &guard.UnsafeInputError{Msg: message}
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode()&0o111 != 0
}

// assertAllowedToolPath 校验工具可执行文件路径（对齐 assert_allowed_tool_path）。
func assertAllowedToolPath(path, field string) error {
	raw := strings.TrimSpace(path)
	if raw == "" {
		return nil
	}
	if strings.ContainsRune(raw, 0) {
		return &guard.UnsafeInputError{Msg: field + " 含非法字符"}
	}
	if !filepath.IsAbs(raw) {
		return &guard.UnsafeInputError{Msg: field + " 必须是绝对路径: " + raw}
	}
	real := realPath(raw)
	if err := assertWithin(real, allowedToolRoots(), field+" 不在允许的工具目录内: "+raw); err != nil {
		return err
	}
	if info, err := os.Stat(real); err != nil || info.IsDir() {
		return &guard.UnsafeInputError{Msg: field + " 不是已存在的文件: " + raw}
	}
	if !isExecutableFile(real) {
		return &guard.UnsafeInputError{Msg: field + " 不可执行: " + raw}
	}
	return nil
}

// assertAllowedInputPath 校验只读输入路径（对齐 assert_allowed_input_path）。
func assertAllowedInputPath(path, field string) error {
	raw := strings.TrimSpace(path)
	if raw == "" {
		return nil
	}
	if strings.ContainsRune(raw, 0) {
		return &guard.UnsafeInputError{Msg: field + " 含非法字符"}
	}
	if !filepath.IsAbs(raw) {
		return &guard.UnsafeInputError{Msg: field + " 必须是绝对路径: " + raw}
	}
	real := realPath(raw)
	return assertWithin(real, allowedInputRoots(), field+" 不在允许的输入目录内: "+raw)
}

// assertAllowedModulePath 校验 Python 模块/包目录路径（对齐 assert_allowed_module_path）。
func assertAllowedModulePath(path, field string) error {
	raw := strings.TrimSpace(path)
	if raw == "" {
		return nil
	}
	p := raw
	if info, err := os.Stat(raw); err == nil && !info.IsDir() {
		p = filepath.Dir(raw)
	}
	real := realPath(p)
	return assertWithin(real, allowedModuleRoots(), field+" 不在允许的模块根目录内: "+raw)
}

// ValidateRequestPaths 校验请求中的工具/模块/输入/规则配置路径。
func ValidateRequestPaths(request map[string]any) error {
	for _, field := range toolPathFields {
		if err := assertAllowedToolPath(reqString(request, field, ""), field); err != nil {
			return err
		}
	}
	for _, field := range modulePathFields {
		if err := assertAllowedModulePath(reqString(request, field, ""), field); err != nil {
			return err
		}
	}
	for _, field := range inputPathFields {
		if err := assertAllowedInputPath(reqString(request, field, ""), field); err != nil {
			return err
		}
	}
	// VEX 既可以是内联 JSON，也可以是文件路径；只有非 JSON 内联值才做输入根目录校验。
	vexDoc := strings.TrimSpace(reqString(request, "vex_document", ""))
	if vexDoc != "" && !strings.HasPrefix(vexDoc, "{") && !strings.HasPrefix(vexDoc, "[") {
		if err := assertAllowedInputPath(vexDoc, "vex_document"); err != nil {
			return err
		}
	}
	semgrepConfig := strings.TrimSpace(reqString(request, "semgrep_config", ""))
	if semgrepConfig != "" && semgrepConfig != "auto" {
		if strings.Contains(semgrepConfig, "://") {
			return &guard.UnsafeInputError{Msg: "semgrep_config 不接受远程 URL（禁止绕过出站白名单）: " + semgrepConfig}
		}
		if err := assertAllowedInputPath(semgrepConfig, "semgrep_config"); err != nil {
			return err
		}
	}
	return nil
}
