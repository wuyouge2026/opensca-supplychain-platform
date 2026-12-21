// Package engine holds the single source of truth for selectable scan engines.
// 名单与 Spring ScanEngines.ALL / Python core/engine_selection.SELECTABLE_ENGINES 保持一致。
package engine

import (
	"fmt"
	"sort"
	"strings"
)

// SelectableEngines 是有独立 Stage、可被勾选的引擎（顺序即界面展示顺序）。
var SelectableEngines = []string{
	"trivy",
	"semgrep",
	"depreach",
	"osvscanner",
	"dast",
	"provenance",
	"code_clone",
	"zizmor",
}

// CapabilitiesSupportedEngines 对应 Python ScannerCapabilitiesResponse.supported_engines。
var CapabilitiesSupportedEngines = []string{
	"opensca",
	"trivy",
	"semgrep",
	"depreach",
	"osvscanner",
	"jelly",
	"guarddog",
	"ai_malicious",
}

// Normalize 校验并规范化引擎勾选：nil = 未指定（全部引擎）；空列表/未知引擎 = 错误。
func Normalize(raw []string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	seen := make(map[string]bool, len(raw))
	names := make([]string, 0, len(raw))
	for _, value := range raw {
		for _, part := range strings.Split(value, ",") {
			name := strings.TrimSpace(part)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("enabled_engines 不能为空：一次扫描至少要选一个引擎；可选值：%s",
			strings.Join(SelectableEngines, ", "))
	}
	var unknown []string
	allowed := make(map[string]bool, len(SelectableEngines))
	for _, e := range SelectableEngines {
		allowed[e] = true
	}
	for _, name := range names {
		if !allowed[name] {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("未知的扫描引擎：%s；可选值：%s",
			strings.Join(unknown, ", "), strings.Join(SelectableEngines, ", "))
	}
	return names, nil
}
