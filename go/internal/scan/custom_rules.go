package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// 本文件是 Python core/rules/custom_rule.py 的 Go 移植（Phase 3c）：
//   - CustomRuleLoader.load_all：扫描目录下 .yaml/.yml/.json（按文件名排序），逐文件解析；
//     坏文件/缺 rules 字段按 Python 语义跳过（不影响其它文件）；
//   - CustomRule.analyze：component_name / vendor / language / license 匹配，
//     支持 exact / contains / prefix / suffix / regex 五种模式；
//   - 模板变量 {{name}}/{{version}}/{{vendor}}/{{language}} 替换；
//   - 规则顺序与 Python Pipeline 一致：按 priority 升序稳定排序（同优先级内置规则在前、
//     自定义规则按注册顺序在后）。

var customRuleValidSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

// CustomRule 是一条自定义规则（字段对应 CustomRuleConfig + match）。
type CustomRule struct {
	RuleID         string
	RuleName       string
	Category       string
	Severity       string
	Priority       int
	Description    string
	Recommendation string
	MatchType      string
	MatchPattern   string
	MatchMode      string
}

type customRuleConfig struct {
	RuleID         string            `json:"rule_id" yaml:"rule_id"`
	RuleName       string            `json:"rule_name" yaml:"rule_name"`
	Category       string            `json:"category" yaml:"category"`
	Severity       string            `json:"severity" yaml:"severity"`
	Priority       *int              `json:"priority" yaml:"priority"`
	Description    string            `json:"description" yaml:"description"`
	Recommendation string            `json:"recommendation" yaml:"recommendation"`
	Match          map[string]string `json:"match" yaml:"match"`
}

type customRulesFile struct {
	Rules []customRuleConfig `json:"rules" yaml:"rules"`
}

// LoadCustomRules 加载自定义规则目录（不存在/为空返回 nil，与 Python scan_engine 的
// `if os.path.isdir(...)` 行为一致：目录不存在时不加载、不中止扫描）。
func LoadCustomRules(dir string) []CustomRule {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	// os.ReadDir 已按文件名升序（与 Python sorted(os.listdir(...)) 一致）。
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yaml" || ext == ".yml" || ext == ".json" {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	out := []CustomRule{}
	for _, name := range names {
		rules, err := loadCustomRulesFile(filepath.Join(dir, name))
		if err != nil {
			// 与 Python logger.warning("加载自定义规则文件失败 ...") 对齐：跳过坏文件。
			continue
		}
		out = append(out, rules...)
	}
	return out
}

func loadCustomRulesFile(path string) ([]CustomRule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var parsed customRulesFile
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}
	default:
		if err := yaml.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}
	}
	if len(parsed.Rules) == 0 {
		return nil, nil
	}
	rules := make([]CustomRule, 0, len(parsed.Rules))
	for _, cfg := range parsed.Rules {
		// 对应 Pydantic 必填校验：rule_id / rule_name / match 缺失即整个文件加载失败。
		if strings.TrimSpace(cfg.RuleID) == "" || strings.TrimSpace(cfg.RuleName) == "" || cfg.Match == nil {
			return nil, fmt.Errorf("自定义规则缺少必填字段: %s", path)
		}
		category := cfg.Category
		if category == "" {
			category = "custom"
		}
		severity := cfg.Severity
		if !customRuleValidSeverities[severity] {
			severity = "medium"
		}
		priority := 50
		if cfg.Priority != nil {
			priority = *cfg.Priority
		}
		matchType := cfg.Match["type"]
		if matchType == "" {
			matchType = "component_name"
		}
		matchMode := cfg.Match["mode"]
		if matchMode == "" {
			matchMode = "exact"
		}
		rules = append(rules, CustomRule{
			RuleID:         cfg.RuleID,
			RuleName:       cfg.RuleName,
			Category:       category,
			Severity:       severity,
			Priority:       priority,
			Description:    cfg.Description,
			Recommendation: cfg.Recommendation,
			MatchType:      matchType,
			MatchPattern:   cfg.Match["pattern"],
			MatchMode:      matchMode,
		})
	}
	return rules, nil
}

// AnalyzeComponent 对单个组件执行自定义规则匹配（对齐 CustomRule.analyze）。
func (r CustomRule) AnalyzeComponent(comp Component) []Finding {
	var value string
	switch r.MatchType {
	case "component_name":
		value = comp.Name
	case "vendor":
		value = comp.Vendor
	case "language":
		value = comp.Language
	case "license":
		if comp.LicenseName != "" {
			value = comp.LicenseName
		} else {
			value = comp.LicenseSpdxID
		}
	default:
		return nil
	}
	if value == "" {
		return nil
	}
	if !customRuleMatch(value, r.MatchPattern, r.MatchMode) {
		return nil
	}
	f := NewFinding()
	f.RuleID = r.RuleID
	f.RuleName = r.RuleName
	f.Category = r.Category
	f.Severity = r.Severity
	f.Description = formatCustomTemplate(r.Description, comp)
	f.Recommendation = formatCustomTemplate(r.Recommendation, comp)
	f.ExtraData = map[string]any{
		"match_type":    r.MatchType,
		"match_pattern": r.MatchPattern,
		"match_mode":    r.MatchMode,
		"matched_value": value,
	}
	f.ComponentName = comp.Name
	f.ComponentVersion = comp.Version
	return []Finding{f}
}

func customRuleMatch(value, pattern, mode string) bool {
	switch mode {
	case "exact":
		return value == pattern
	case "contains":
		return strings.Contains(value, pattern)
	case "prefix":
		return strings.HasPrefix(value, pattern)
	case "suffix":
		return strings.HasSuffix(value, pattern)
	case "regex":
		re, err := regexp.Compile(pattern)
		if err != nil {
			return false
		}
		return re.MatchString(value)
	default:
		return false
	}
}

func formatCustomTemplate(template string, comp Component) string {
	// 与 Python 顺序 replace 保持一致。
	out := strings.ReplaceAll(template, "{{name}}", comp.Name)
	out = strings.ReplaceAll(out, "{{version}}", comp.Version)
	out = strings.ReplaceAll(out, "{{vendor}}", comp.Vendor)
	out = strings.ReplaceAll(out, "{{language}}", comp.Language)
	return out
}
