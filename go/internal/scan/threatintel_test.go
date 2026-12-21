package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func writeIntelFiles(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	platform := filepath.Join(root, "platform")
	if err := os.MkdirAll(platform, 0o755); err != nil {
		t.Fatal(err)
	}
	kev := `{"count":1,"cves":[{"cve":"CVE-2021-44228"}]}`
	epss := `{"scores":[
		{"cve":"CVE-2021-23337","epss":0.55,"percentile":0.97},
		{"cve":"CVE-2020-8203","epss":0.1,"percentile":0.9},
		{"cve":"CVE-2024-0001","epss":0.02,"percentile":0.0},
		{"cve":"CVE-2021-44228","epss":0.3,"percentile":0.8}
	]}`
	if err := os.WriteFile(filepath.Join(platform, "kev.json"), []byte(kev), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(platform, "epss-top.json"), []byte(epss), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestThreatIntel_LoadAndQuery(t *testing.T) {
	ti := NewThreatIntel(writeIntelFiles(t))
	if !ti.IsKEV("cve-2021-44228") || ti.IsKEV("CVE-2020-8203") {
		t.Error("KEV 查询不符")
	}
	if epss, pct, ok := ti.EPSS("CVE-2021-23337"); !ok || epss != 0.55 || pct != 0.97 {
		t.Errorf("EPSS 查询不符: %v %v %v", epss, pct, ok)
	}
	if _, _, ok := ti.EPSS("CVE-9999-0000"); ok {
		t.Error("不存在的 CVE 不应返回 EPSS")
	}
	if epss, _, ok := ti.EPSS(""); ok || epss != 0 {
		t.Error("空 CVE 不应返回 EPSS")
	}
	// 缺省库：no-op
	empty := NewThreatIntel(filepath.Join(t.TempDir(), "missing"))
	if empty.IsKEV("CVE-2021-44228") {
		t.Error("缺库时不应命中 KEV")
	}
	if score, tags := empty.ApplyPriority(70, "CVE-2021-44228"); score != 70 || len(tags) != 0 {
		t.Errorf("缺库时应 no-op: %v %v", score, tags)
	}
}

func TestThreatIntel_ApplyPriority(t *testing.T) {
	ti := NewThreatIntel(writeIntelFiles(t))
	cases := []struct {
		name      string
		base      float64
		cve       string
		wantScore float64
		wantTags  map[string]any
	}{
		// CVE-2021-44228 同时命中 KEV（max(base,92)）与 EPSS 0.3（≥0.1 → +5）：92+5=97
		{"kev + epss>=0.1", 70, "CVE-2021-44228", 97, map[string]any{"kev": true, "epss": 0.3, "epss_percentile": 0.8, "epss_boost": 5.0}},
		{"epss>=0.5 boost 10", 50, "CVE-2021-23337", 60, map[string]any{"epss": 0.55, "epss_percentile": 0.97, "epss_boost": 10.0}},
		{"epss>=0.1 boost 5", 50, "CVE-2020-8203", 55, map[string]any{"epss": 0.1, "epss_percentile": 0.9, "epss_boost": 5.0}},
		{"epss>=0.02 boost 2 zero percentile omitted", 50, "CVE-2024-0001", 52, map[string]any{"epss": 0.02, "epss_boost": 2.0}},
		{"unknown cve", 50, "CVE-0000-0000", 50, map[string]any{}},
		{"cap at 100", 99, "CVE-2021-23337", 100, map[string]any{"epss": 0.55, "epss_percentile": 0.97, "epss_boost": 10.0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, tags := ti.ApplyPriority(tc.base, tc.cve)
			if score != tc.wantScore {
				t.Errorf("score = %v, want %v", score, tc.wantScore)
			}
			if len(tags) != len(tc.wantTags) {
				t.Errorf("tags = %v, want %v", tags, tc.wantTags)
			}
			for k, want := range tc.wantTags {
				if tags[k] != want {
					t.Errorf("tags[%s] = %v (%T), want %v (%T)", k, tags[k], tags[k], want, want)
				}
			}
		})
	}
}

func TestExtractCVE(t *testing.T) {
	cases := []struct {
		extra  map[string]any
		ruleID string
		want   string
	}{
		{map[string]any{"cve_id": " cve-2021-44228 "}, "", "CVE-2021-44228"},
		{map[string]any{"cve": "CVE-2020-8203"}, "", "CVE-2020-8203"},
		{map[string]any{"vulnerability_id": "CVE-2024-0001"}, "", "CVE-2024-0001"},
		{map[string]any{"cve_id": "GHSA-xxx"}, "CVE-2021-23337", "CVE-2021-23337"},
		{map[string]any{}, "CVE-2021-44228", "CVE-2021-44228"},
		{map[string]any{"cve_id": []any{"CVE-1"}}, "CN_VULN_001", ""},
		{nil, "", ""},
	}
	for _, tc := range cases {
		if got := ExtractCVE(tc.extra, tc.ruleID); got != tc.want {
			t.Errorf("ExtractCVE(%v, %q) = %q, want %q", tc.extra, tc.ruleID, got, tc.want)
		}
	}
}

func TestScoreCalculator_ThreatIntelIntegration(t *testing.T) {
	t.Setenv("OPENSCA_LIBPACK_ROOT", "")
	calc := NewScoreCalculator("")
	calc.ThreatIntel = NewThreatIntel(writeIntelFiles(t))

	// trivy 发现 CVE-2021-44228：base 70 × 可达性 0.7 = 49 → KEV 拉到 92，EPSS 0.3 再加 5 → 97
	f := vulnFinding("CVE-2021-44228", "critical", map[string]any{"source": "trivy", "base_score": 70})
	if got := calc.ComponentScore([]Finding{f}); got != 97 {
		t.Errorf("KEV+EPSS 命中后组件分 = %v, want 97", got)
	}
	if f.ExtraData["kev"] != true {
		t.Errorf("extra_data 应写入 kev 标注: %v", f.ExtraData)
	}
	if f.ExtraData["epss"] != 0.3 {
		t.Errorf("extra_data 应写入 epss 标注: %v", f.ExtraData)
	}

	// EPSS 0.55：49 + 10 = 59
	f2 := vulnFinding("CVE-2021-23337", "high", map[string]any{"source": "trivy", "base_score": 70})
	if got := calc.ComponentScore([]Finding{f2}); got != 59 {
		t.Errorf("EPSS 加价后组件分 = %v, want 59", got)
	}
	if f2.ExtraData["epss_boost"] != 10.0 {
		t.Errorf("缺少 epss_boost 标注: %v", f2.ExtraData)
	}

	// 无 CVE 的发现不受影响
	f3 := vulnFinding("CN_VULN_001", "medium", map[string]any{"cve_id": "NOT-A-CVE"})
	if got := calc.ComponentScore([]Finding{f3}); got != 40 {
		t.Errorf("无 CVE 时组件分 = %v, want 40", got)
	}
	if _, ok := f3.ExtraData["kev"]; ok {
		t.Errorf("无 CVE 不应写入 kev 标注: %v", f3.ExtraData)
	}
}
