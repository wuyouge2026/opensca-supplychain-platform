package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRuleFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadCustomRules_YAMLAndJSON(t *testing.T) {
	dir := t.TempDir()
	writeRuleFile(t, dir, "b.yaml", `rules:
  - rule_id: "CUSTOM-001"
    rule_name: "禁止使用 lodash"
    category: "custom"
    severity: "high"
    priority: 35
    description: "使用了 {{name}}@{{version}}（{{vendor}} / {{language}}）"
    recommendation: "替换为原生方法"
    match:
      type: "component_name"
      pattern: "lodash"
      mode: "exact"
  - rule_id: "CUSTOM-002"
    rule_name: "禁止 GPL 许可证组件"
    match:
      type: "license"
      pattern: "GPL"
      mode: "contains"
`)
	writeRuleFile(t, dir, "a.json", `{"rules":[{"rule_id":"CUSTOM-003","rule_name":"可疑厂商","severity":"bogus","priority":15,"match":{"type":"vendor","pattern":".*\\.corp","mode":"regex"}}]}`)
	// 坏 YAML / 缺必填字段 JSON / 非规则扩展名：都应被跳过，不影响其它文件
	writeRuleFile(t, dir, "bad.yaml", "rules: [unclosed")
	writeRuleFile(t, dir, "invalid.json", `{"rules":[{"rule_name":"缺少 rule_id","match":{"type":"vendor","pattern":"x"}}]}`)
	writeRuleFile(t, dir, "notes.txt", "- rule_id: IGNORED")

	rules := LoadCustomRules(dir)
	if len(rules) != 3 {
		t.Fatalf("期望加载 3 条规则，实际 %d: %+v", len(rules), rules)
	}
	// 文件名排序：a.json → b.yaml（再按文件内顺序）
	if rules[0].RuleID != "CUSTOM-003" || rules[1].RuleID != "CUSTOM-001" || rules[2].RuleID != "CUSTOM-002" {
		t.Fatalf("规则顺序不符: %v %v %v", rules[0].RuleID, rules[1].RuleID, rules[2].RuleID)
	}
	// 默认值/非法 severity 收敛
	if rules[0].Severity != "medium" || rules[0].Category != "custom" || rules[0].Priority != 15 {
		t.Errorf("CUSTOM-003 默认值不符: %+v", rules[0])
	}
	if rules[2].Severity != "medium" || rules[2].Priority != 50 || rules[2].Category != "custom" ||
		rules[2].MatchType != "license" || rules[2].MatchMode != "contains" {
		t.Errorf("CUSTOM-002 默认值不符: %+v", rules[2])
	}
	if rules[1].MatchType != "component_name" || rules[1].MatchMode != "exact" || rules[1].Priority != 35 {
		t.Errorf("CUSTOM-001 字段不符: %+v", rules[1])
	}
}

func TestLoadCustomRules_EmptyAndMissingDir(t *testing.T) {
	if rules := LoadCustomRules(""); len(rules) != 0 {
		t.Errorf("空目录参数应返回空: %v", rules)
	}
	if rules := LoadCustomRules(filepath.Join(t.TempDir(), "missing")); len(rules) != 0 {
		t.Errorf("不存在的目录应返回空（与 Python os.path.isdir 行为一致）: %v", rules)
	}
}

func TestCustomRule_AnalyzeComponent(t *testing.T) {
	comp := Component{
		Name: "lodash", Version: "4.17.20", Vendor: "evil.corp",
		Language: "JavaScript", LicenseName: "GNU GPL v3", LicenseSpdxID: "GPL-3.0-only",
	}
	cases := []struct {
		name string
		rule CustomRule
		want bool
	}{
		{"component_name exact", CustomRule{RuleID: "R1", RuleName: "n", Category: "custom", Severity: "high", Description: "{{name}}@{{version}} by {{vendor}} [{{language}}]", MatchType: "component_name", MatchPattern: "lodash", MatchMode: "exact"}, true},
		{"component_name contains", CustomRule{RuleID: "R2", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "component_name", MatchPattern: "dash", MatchMode: "contains"}, true},
		{"component_name prefix", CustomRule{RuleID: "R3", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "component_name", MatchPattern: "lo", MatchMode: "prefix"}, true},
		{"component_name suffix", CustomRule{RuleID: "R4", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "component_name", MatchPattern: "ash", MatchMode: "suffix"}, true},
		{"vendor regex", CustomRule{RuleID: "R5", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "vendor", MatchPattern: `.*\.corp`, MatchMode: "regex"}, true},
		{"license from license_name", CustomRule{RuleID: "R6", RuleName: "n", Category: "custom", Severity: "high", MatchType: "license", MatchPattern: "GPL", MatchMode: "contains"}, true},
		{"language mismatch", CustomRule{RuleID: "R7", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "language", MatchPattern: "Python", MatchMode: "exact"}, false},
		{"unknown type", CustomRule{RuleID: "R8", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "purl", MatchPattern: "x", MatchMode: "exact"}, false},
		{"unknown mode", CustomRule{RuleID: "R9", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "component_name", MatchPattern: "lodash", MatchMode: "glob"}, false},
		{"invalid regex", CustomRule{RuleID: "R10", RuleName: "n", Category: "custom", Severity: "medium", MatchType: "vendor", MatchPattern: "[", MatchMode: "regex"}, false},
	}
	for _, tc := range cases {
		got := tc.rule.AnalyzeComponent(comp)
		if tc.want {
			if len(got) != 1 {
				t.Errorf("%s: 期望 1 条发现，实际 %d", tc.name, len(got))
				continue
			}
			f := got[0]
			if f.RuleID != tc.rule.RuleID || f.ComponentName != "lodash" || f.ComponentVersion != "4.17.20" || f.Status != "open" {
				t.Errorf("%s: 发现字段不符: %+v", tc.name, f)
			}
			if f.ExtraData["match_type"] != tc.rule.MatchType || f.ExtraData["match_pattern"] != tc.rule.MatchPattern || f.ExtraData["match_mode"] != tc.rule.MatchMode {
				t.Errorf("%s: extra_data 不符: %+v", tc.name, f.ExtraData)
			}
		} else if len(got) != 0 {
			t.Errorf("%s: 期望不命中，实际 %+v", tc.name, got)
		}
	}

	// 模板替换与 license 回退 SPDX
	rule := CustomRule{RuleID: "T1", RuleName: "模板", Category: "custom", Severity: "low",
		Description: "{{name}}@{{version}} by {{vendor}} [{{language}}]", Recommendation: "升级 {{name}}",
		MatchType: "component_name", MatchPattern: "lodash", MatchMode: "exact"}
	got := rule.AnalyzeComponent(comp)
	if len(got) != 1 || got[0].Description != "lodash@4.17.20 by evil.corp [JavaScript]" || got[0].Recommendation != "升级 lodash" || got[0].Severity != "low" {
		t.Errorf("模板替换不符: %+v", got)
	}
	noName := Component{Name: "x", LicenseSpdxID: "GPL-3.0-only"}
	licenseRule := CustomRule{RuleID: "L1", RuleName: "license", Category: "custom", Severity: "high", MatchType: "license", MatchPattern: "GPL", MatchMode: "contains"}
	if lf := licenseRule.AnalyzeComponent(noName); len(lf) != 1 || lf[0].ExtraData["matched_value"] != "GPL-3.0-only" {
		t.Errorf("license 应回退到 SPDX: %+v", lf)
	}
	empty := Component{Name: ""}
	exact := CustomRule{RuleID: "E1", RuleName: "name", Category: "custom", Severity: "medium", MatchType: "component_name", MatchPattern: "", MatchMode: "exact"}
	if ef := exact.AnalyzeComponent(empty); len(ef) != 0 {
		t.Errorf("空字段不应命中: %+v", ef)
	}
}

func TestAnalyzeComponent_CustomRulePriorityOrder(t *testing.T) {
	comp := Component{Name: "lodash", Version: "4.17.20"}
	data := &RuleData{CustomRules: []CustomRule{
		{RuleID: "C-30", RuleName: "p30", Category: "custom", Severity: "medium", Priority: 30, MatchType: "component_name", MatchPattern: "lodash", MatchMode: "exact"},
		{RuleID: "C-5", RuleName: "p5", Category: "custom", Severity: "medium", Priority: 5, MatchType: "component_name", MatchPattern: "lodash", MatchMode: "exact"},
		{RuleID: "C-10", RuleName: "p10", Category: "custom", Severity: "medium", Priority: 10, MatchType: "component_name", MatchPattern: "lodash", MatchMode: "exact"},
	}}
	findings := data.AnalyzeComponent(comp, []Component{comp}, RuleFlags{})
	if len(findings) != 3 {
		t.Fatalf("期望 3 条发现，实际 %d", len(findings))
	}
	order := []string{findings[0].RuleID, findings[1].RuleID, findings[2].RuleID}
	if strings.Join(order, ",") != "C-5,C-10,C-30" {
		t.Errorf("自定义规则未按 priority 升序执行: %v", order)
	}
}
