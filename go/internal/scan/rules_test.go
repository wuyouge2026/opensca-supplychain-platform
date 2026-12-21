package scan

import (
	"path/filepath"
	"strings"
	"testing"
)

func loadTestRules(t *testing.T) *RuleData {
	t.Helper()
	data := LoadRuleData(filepath.Join("testdata", "rules"))
	if len(data.MissingFiles) > 0 {
		t.Fatalf("规则数据文件缺失: %v", data.MissingFiles)
	}
	return data
}

func TestRules_CNVuln(t *testing.T) {
	data := loadTestRules(t)
	comp := Component{Name: "log4j-core", Version: "2.14.1"}
	findings := data.analyzeCNVuln(comp)
	if len(findings) != 4 {
		t.Fatalf("CNVuln findings = %d, want 4（2.14.1 命中 44228/45046/45105/44832）", len(findings))
	}
	cves := map[string]bool{}
	for _, f := range findings {
		if f.RuleID != "CN_VULN_001" || f.Category != "vulnerability" {
			t.Errorf("finding 元数据不符: %+v", f)
		}
		cves[getStr(f.ExtraData, "cve_id", "")] = true
	}
	for _, want := range []string{"CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2021-44832"} {
		if !cves[want] {
			t.Errorf("缺少 %s 命中: %v", want, cves)
		}
	}
	if got := data.analyzeCNVuln(Component{Name: "log4j-core", Version: "2.17.1"}); len(got) != 0 {
		t.Errorf("2.17.1 不应命中国内漏洞库，得到 %d 条", len(got))
	}
	// 通配范围 * 的条目
	if got := data.analyzeCNVuln(Component{Name: "tensrflwo", Version: "9.9.9"}); len(got) != 1 {
		t.Errorf("通配范围条目应命中，得到 %d 条", len(got))
	}
}

func TestRules_Malicious(t *testing.T) {
	data := loadTestRules(t)

	exact := data.analyzeMalicious(Component{Name: "requesrs", Version: "1.0.0"})
	if len(exact) != 1 || getStr(exact[0].ExtraData, "match_type", "") != "exact" {
		t.Fatalf("精确匹配不符: %+v", exact)
	}
	if exact[0].Severity != "high" || exact[0].RuleID != "MALICIOUS_001" {
		t.Errorf("exact finding 元数据不符: %+v", exact[0])
	}

	// 正品 requests 是条目的 target：不得被模糊匹配误报
	if got := data.analyzeMalicious(Component{Name: "requests", Version: "2.25.0"}); len(got) != 0 {
		t.Errorf("正品 target 不应命中: %+v", got)
	}

	// 仿冒拼写 requesrx 与 requesrs 编辑距离 1 → 模糊命中
	fuzzy := data.analyzeMalicious(Component{Name: "requesrx", Version: "1.0.0"})
	if len(fuzzy) != 1 || getStr(fuzzy[0].ExtraData, "match_type", "") != "fuzzy" {
		t.Fatalf("模糊匹配不符: %+v", fuzzy)
	}

	// 短名称（<=4）阈值 0：不得模糊命中
	if got := data.analyzeMalicious(Component{Name: "abcd", Version: "1.0"}); len(got) != 0 {
		t.Errorf("短名称不应模糊命中: %+v", got)
	}
}

func TestRules_SourceRisk(t *testing.T) {
	data := loadTestRules(t)

	risky := Component{
		Name: "x", Version: "1.0",
		Purl: "pkg:generic/x@1.0?repository_url=https://repo.untrusted-source.com/x",
	}
	got := data.analyzeSourceRisk(risky)
	// purl qualifier 里的值未 URL 编码时按原样作为 URL；untrusted 域名命中 high
	if len(got) != 1 || got[0].Severity != "high" {
		t.Fatalf("来源风险命中不符: %+v", got)
	}

	unknown := data.analyzeSourceRisk(Component{Name: "y", Version: "1.0"})
	if len(unknown) != 1 || unknown[0].Severity != "info" || getStr(unknown[0].ExtraData, "match_type", "") != "unknown" {
		t.Fatalf("未知来源应返回 info: %+v", unknown)
	}

	safe := Component{Name: "z", Version: "1.0"}
	safe.RawMetadata = map[string]any{"repository_url": "https://registry.npmjs.org/foo"}
	if got := data.analyzeSourceRisk(safe); len(got) != 0 {
		t.Errorf("官方源(safe)不应产生发现: %+v", got)
	}

	// 命中 github unknown-org 模式
	// 对齐 Python：pattern 对完整 URL 匹配，因此带 scheme 的 URL 不命中模式规则；
	// 无 scheme 的来源串才会命中 github.com/unknown-org/*。
	pattern := Component{Name: "w", Version: "1.0"}
	pattern.RawMetadata = map[string]any{"url": "github.com/unknown-org/repo"}
	if got := data.analyzeSourceRisk(pattern); len(got) != 1 || got[0].Severity != "medium" {
		t.Errorf("GitHub 未知组织模式应命中 medium: %+v", got)
	}
	withScheme := Component{Name: "w", Version: "1.0"}
	withScheme.RawMetadata = map[string]any{"url": "https://github.com/unknown-org/repo"}
	if got := data.analyzeSourceRisk(withScheme); len(got) != 0 {
		t.Errorf("带 scheme 的 URL 不应命中 pattern 规则（与 Python 一致）: %+v", got)
	}
}

func TestRules_VersionPolicy(t *testing.T) {
	data := loadTestRules(t)
	flags := RuleFlags{VersionPolicy: true}
	cases := []struct {
		version string
		want    []string
	}{
		{"1.0.0", nil},
		{"1.x", []string{"unpinned"}},
		{"~1.2.3", []string{"unpinned"}},
		{"2.0.0-beta", []string{"prerelease"}},
		{"2.0.0-rc1", []string{"prerelease"}},
		{"1.x-beta", []string{"unpinned", "prerelease"}},
		{"", nil},
	}
	for _, tc := range cases {
		got := analyzeVersionPolicy(Component{Name: "p", Version: tc.version})
		types := []string{}
		for _, f := range got {
			types = append(types, getStr(f.ExtraData, "policy_type", ""))
		}
		if len(types) != len(tc.want) {
			t.Errorf("version %q policy types=%v, want %v", tc.version, types, tc.want)
			continue
		}
		for i := range types {
			if types[i] != tc.want[i] {
				t.Errorf("version %q policy types=%v, want %v", tc.version, types, tc.want)
			}
		}
	}
	_ = flags
	// 通过总入口确认开关关闭时不产生 finding
	off := data.AnalyzeComponent(Component{Name: "p", Version: "1.x"}, nil, RuleFlags{})
	for _, f := range off {
		if f.RuleID == "VERSION_POLICY_001" {
			t.Errorf("VersionPolicy 关闭时不应产出 finding")
		}
	}
}

func TestRules_LicenseCheck(t *testing.T) {
	data := loadTestRules(t)
	cases := []struct {
		spdx     string
		wantSev  string // "" 表示无 finding
		contains string
	}{
		{"", "info", "未声明许可证信息"},
		{"MIT", "", ""},
		{"GPL-3.0-only", "medium", "GPL"},
		{"SSPL-1.0", "high", "禁止用于商业用途"},
		{"NoSuch-1.0", "info", "未知许可证"},
	}
	for _, tc := range cases {
		got := data.analyzeLicenseCheck(Component{Name: "pkg", Version: "1.0", LicenseSpdxID: tc.spdx})
		if tc.wantSev == "" {
			if len(got) != 0 {
				t.Errorf("spdx %q 不应产生 finding: %+v", tc.spdx, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Severity != tc.wantSev || !strings.Contains(got[0].Description, tc.contains) {
			t.Errorf("spdx %q 结果不符: %+v", tc.spdx, got)
		}
	}
}

func TestRules_OrderMatchesPython(t *testing.T) {
	data := loadTestRules(t)
	// 一个组件同时命中多类规则：发现顺序应为 CNVuln → Malicious → SourceRisk → VersionPolicy → LicenseCheck
	comp := Component{Name: "lodash-es", Version: "1.x"}
	findings := data.AnalyzeComponent(comp, []Component{comp}, DefaultRuleFlags())
	order := []string{}
	for _, f := range findings {
		order = append(order, f.RuleID)
	}
	want := []string{"MALICIOUS_001", "SOURCE_RISK_001", "VERSION_POLICY_001", "LICENSE_CHECK_001"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("规则执行顺序 = %v, want %v", order, want)
	}
}
