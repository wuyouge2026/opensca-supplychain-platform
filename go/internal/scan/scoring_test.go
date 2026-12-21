package scan

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func vulnFinding(ruleID, severity string, extra map[string]any) Finding {
	f := NewFinding()
	f.RuleID = ruleID
	f.RuleName = "r"
	f.Category = "vulnerability"
	f.Severity = severity
	f.Description = "d"
	if extra != nil {
		f.ExtraData = extra
	}
	return f
}

func TestScoreCalculator_ComponentScore(t *testing.T) {
	c := NewScoreCalculator("")
	cases := []struct {
		name     string
		findings []Finding
		want     float64
	}{
		{"no findings", nil, 0},
		{"single cvss_9_10", []Finding{vulnFinding("vulnerability.cvss_9_10", "critical", nil)}, 85},
		{"two findings capped at 100", []Finding{
			vulnFinding("X", "critical", nil), vulnFinding("Y", "high", nil),
		}, 100},
		{"two medium findings", []Finding{
			vulnFinding("X", "medium", nil), vulnFinding("Y", "medium", nil),
		}, 54},
		{"two trivy findings with reachability 0.7", []Finding{
			vulnFinding("CVE-1", "high", map[string]any{"source": "trivy", "base_score": 70}),
			vulnFinding("CVE-2", "high", map[string]any{"source": "trivy", "base_score": 70}),
		}, 66.15},
		{"osv is_called true", []Finding{
			vulnFinding("CVE-3", "high", map[string]any{"source": "osv-scanner", "base_score": 70, "is_called": true}),
		}, 70},
		{"osv is_called false", []Finding{
			vulnFinding("CVE-3", "high", map[string]any{"source": "osv-scanner", "base_score": 70, "is_called": false}),
		}, 21},
		{"osv is_called absent", []Finding{
			vulnFinding("CVE-3", "high", map[string]any{"source": "osv-scanner", "base_score": 70}),
		}, 49},
		{"vex false_positive excluded", []Finding{
			func() Finding { f := vulnFinding("X", "critical", nil); f.Status = "false_positive"; return f }(),
			vulnFinding("vulnerability.cvss_9_10", "critical", nil),
		}, 85},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := c.ComponentScore(tc.findings)
			if math.Abs(got-tc.want) > 1e-9 {
				t.Errorf("ComponentScore = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestScoreCalculator_ReachabilityFactor(t *testing.T) {
	cases := []struct {
		name  string
		extra map[string]any
		want  float64
	}{
		{"depreach empty reachability", map[string]any{"source": "depreach"}, 0.7},
		{"depreach reachable", map[string]any{"source": "depreach", "reachability": map[string]any{"p1": map[string]any{"is_reachable": true}}}, 1.0},
		{"depreach unreachable", map[string]any{"source": "depreach", "reachability": map[string]any{"p1": map[string]any{"is_reachable": false}}}, 0.3},
		{"semgrep", map[string]any{"source": "semgrep"}, 0.7},
		{"jelly", map[string]any{"source": "jelly"}, 0.7},
		{"pipeline rule no discount", map[string]any{}, 1.0},
	}
	for _, tc := range cases {
		f := NewFinding()
		f.ExtraData = tc.extra
		if got := ReachabilityFactor(f); got != tc.want {
			t.Errorf("%s: ReachabilityFactor = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestScoreCalculator_ProjectScore(t *testing.T) {
	c := NewScoreCalculator("")
	comps := []EnhancedComponent{
		{Component: Component{Name: "a", Version: "1"}, RiskScore: 50},
		{Component: Component{Name: "b", Version: "1"}, RiskScore: 30},
	}
	score, level := c.ProjectScore(comps)
	if score != 45.0 || level != "Medium" {
		t.Errorf("ProjectScore = %v/%s, want 45/Medium", score, level)
	}
	if score, level := c.ProjectScore(nil); score != 0 || level != "None" {
		t.Errorf("ProjectScore(empty) = %v/%s, want 0/None", score, level)
	}
}

func TestScoreCalculator_DimensionScores(t *testing.T) {
	c := NewScoreCalculator("")
	list := []Finding{
		vulnFinding("CN_VULN_001", "medium", nil),
		func() Finding {
			f := NewFinding()
			f.RuleID, f.Category, f.Severity, f.Description = "MALICIOUS_001", "malicious", "high", "d"
			return f
		}(),
		func() Finding {
			f := NewFinding()
			f.RuleID, f.Category, f.Severity, f.Description = "LICENSE_CHECK_001", "license", "medium", "d"
			return f
		}(),
		func() Finding {
			f := NewFinding()
			f.RuleID, f.Category, f.Severity, f.Description = "VERSION_POLICY_001", "version_policy", "low", "d"
			return f
		}(),
		func() Finding {
			f := NewFinding()
			f.RuleID, f.Category, f.Severity, f.Description = "SOURCE_RISK_001", "source_risk", "info", "d"
			return f
		}(),
	}
	ds := c.DimensionScores(list)
	if ds.MaliciousRisk != 65 || ds.VulnerabilityDensity != 40 || ds.SourceRisk != 5 ||
		ds.VersionPolicy != 15 || ds.LicenseRisk != 40 || ds.Deprecated != 0 || ds.ExploitDifficulty != 45 {
		t.Errorf("DimensionScores = %+v", ds)
	}
}

func TestSeverityLabel(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{0, "None"}, {14.99, "None"}, {15, "Low"}, {39.99, "Low"},
		{40, "Medium"}, {64.99, "Medium"}, {65, "High"}, {84.99, "High"},
		{85, "Critical"}, {100, "Critical"},
	}
	for _, tc := range cases {
		if got := SeverityLabel(tc.score); got != tc.want {
			t.Errorf("SeverityLabel(%v) = %q, want %q", tc.score, got, tc.want)
		}
	}
	if SeverityLabelCN(90) != "极危" || SeverityLabelCN(0) != "无风险" {
		t.Error("SeverityLabelCN 结果不符合预期")
	}
}

func TestLoadWeights_OverridesDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "weights.yaml")
	content := `# 测试权重
risk_base_scores:
  vulnerability.cvss_9_10: 90
project_score:
  max_component_weight: 1.0
  mean_share_divisor: 2.0
component_score:
  other_findings_weight: 0.5
dimension_weights:
  vulnerability: 0.5
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewScoreCalculator(path)
	if c.RiskBaseScores["vulnerability.cvss_9_10"] != 90 {
		t.Errorf("risk base score 未覆盖: %v", c.RiskBaseScores["vulnerability.cvss_9_10"])
	}
	if c.ComponentScore([]Finding{vulnFinding("vulnerability.cvss_9_10", "critical", nil)}) != 90 {
		t.Error("基础分覆盖未生效")
	}
	// 90 同分两条: 90 + 90*0.5 = 135 → cap 100
	two := []Finding{
		vulnFinding("vulnerability.cvss_9_10", "critical", nil),
		vulnFinding("vulnerability.cvss_9_10", "critical", nil),
	}
	if got := c.ComponentScore(two); got != 100 {
		t.Errorf("component weight 覆盖未生效: %v", got)
	}
	score, _ := c.ProjectScore([]EnhancedComponent{
		{Component: Component{Name: "a"}, RiskScore: 50},
		{Component: Component{Name: "b"}, RiskScore: 30},
	})
	// 50*1.0 + 80/(2*2.0) = 70
	if score != 70 {
		t.Errorf("project weight 覆盖未生效: %v (want 70)", score)
	}
}

func TestNormalizeSeverity(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{nil, "medium"}, {"", "medium"}, {"HIGH", "high"}, {"高危", "high"}, {"极危", "critical"},
		{"9.8", "critical"}, {"9.0", "critical"}, {"8.9", "high"}, {"7.0", "high"},
		{"6.9", "medium"}, {"4.0", "medium"}, {"3.9", "low"}, {float64(9.5), "critical"},
		{"weird", "weird"},
	}
	for _, tc := range cases {
		if got := NormalizeSeverity(tc.in); got != tc.want {
			t.Errorf("NormalizeSeverity(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
