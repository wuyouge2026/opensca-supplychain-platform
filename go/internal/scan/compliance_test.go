package scan

import (
	"context"
	"testing"
)

func TestComplianceBaselinesLoaded(t *testing.T) {
	ids := ComplianceBaselineIDs()
	want := []string{"dengbao_general", "dbll_v2", "financial_2024", "basic"}
	if len(ids) != len(want) {
		t.Fatalf("baseline ids = %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Errorf("baseline[%d] = %q, want %q", i, ids[i], want[i])
		}
	}
	counts := map[string]int{}
	for _, id := range ids {
		counts[id] = len(complianceControlsFor(id))
	}
	if counts["dengbao_general"] != 71 || counts["dbll_v2"] != 6 || counts["financial_2024"] != 8 || counts["basic"] != 5 {
		t.Errorf("基线控制项数量不符: %v", counts)
	}
}

func TestCheckCompliance_StatusesAndMatching(t *testing.T) {
	findings := []Finding{
		vulnFinding("CN_VULN_001", "medium", nil),
		func() Finding {
			f := NewFinding()
			f.RuleID, f.RuleName, f.Category, f.Severity, f.Description = "MALICIOUS_001", "恶意包检测", "malicious", "high", "d"
			return f
		}(),
		vulnFinding("CVE-2024-0001", "high", map[string]any{"source": "trivy"}),
	}
	results := CheckCompliance(findings, "dbll_v2")
	if len(results) != 6 {
		t.Fatalf("dbll_v2 results = %d, want 6", len(results))
	}
	byID := map[string]map[string]any{}
	for _, r := range results {
		byID[r["id"].(string)] = r
	}
	// SC.1: MALICIOUS 命中且 high → 不符合
	sc1 := byID["SC.1"]
	if sc1["status"] != "不符合" || sc1["severity"] != "高危" || len(sc1["matched_rules"].([]string)) != 1 || sc1["matched_rules"].([]string)[0] != "MALICIOUS" {
		t.Errorf("SC.1 不符: %v", sc1)
	}
	// SC.2: 无 SOURCE_RISK/PROVENANCE → 未覆盖
	if sc2 := byID["SC.2"]; sc2["status"] != "未覆盖" || len(sc2["matched_rules"].([]string)) != 0 {
		t.Errorf("SC.2 不符: %v", sc2)
	}
	// SC.3: TRIVY / MALICIOUS 命中 → 不符合；matched 顺序与基线 related_rules 一致。
	// 注意：CN_VULN_001 的标签拆分（CN_VULN_001/CN/VULN/001）不含 "CN_VULN"，
	// 因此 CN_VULN 不参与匹配（与 Python _finding_tags 完全一致）。
	sc3 := byID["SC.3"]
	matched := sc3["matched_rules"].([]string)
	if sc3["status"] != "不符合" || len(matched) != 2 || matched[0] != "TRIVY" || matched[1] != "MALICIOUS" {
		t.Errorf("SC.3 不符: %v (matched=%v)", sc3, matched)
	}
	// SC.4: TRIVY → 不符合，中文 severity 严重
	sc4 := byID["SC.4"]
	if sc4["status"] != "不符合" || sc4["severity"] != "严重" {
		t.Errorf("SC.4 不符: %v", sc4)
	}
	for _, id := range []string{"SC.5", "SC.6"} {
		if byID[id]["status"] != "未覆盖" {
			t.Errorf("%s 应未覆盖: %v", id, byID[id])
		}
	}
	// evaluation_items 不得为 nil（JSON 输出 []）
	if items, ok := sc1["evaluation_items"].([]string); !ok || items == nil {
		t.Errorf("evaluation_items 应为非 nil 切片: %v", sc1["evaluation_items"])
	}

	// 仅 medium 漏洞（source=trivy → TRIVY 标签）→ 部分符合（非 不符合）
	mediumOnly := CheckCompliance([]Finding{vulnFinding("CVE-2024-0002", "medium", map[string]any{"source": "trivy"})}, "basic")
	byID = map[string]map[string]any{}
	for _, r := range mediumOnly {
		byID[r["id"].(string)] = r
	}
	if byID["B1"]["status"] != "部分符合" || byID["B4"]["status"] != "未覆盖" {
		t.Errorf("medium-only 状态不符: B1=%v B4=%v", byID["B1"]["status"], byID["B4"]["status"])
	}
}

func TestCheckCompliance_OSVSourceTagAndUnknownBaseline(t *testing.T) {
	// GHSA-x 的 rule_id 前缀为 GHSA（按 "-" 切分）；source=osv-scanner 归一为 OSV_SCANNER / OSVSCANNER
	f := vulnFinding("GHSA-xxxx-yyyy-zzzz", "high", map[string]any{"source": "osv-scanner"})
	results := CheckCompliance([]Finding{f}, "basic")
	byID := map[string]map[string]any{}
	for _, r := range results {
		byID[r["id"].(string)] = r
	}
	if byID["B1"]["status"] != "不符合" {
		t.Errorf("osv-scanner source 应命中 B1（TRIVY/OSVSCANNER）: %v", byID["B1"])
	}

	// 未知基线/空基线 → 回退 dengbao_general（71 项）
	if got := CheckCompliance(nil, "no-such-baseline"); len(got) != 71 {
		t.Errorf("未知基线应回退 dengbao_general: %d", len(got))
	}
	if got := CheckCompliance(nil, ""); len(got) != 71 {
		t.Errorf("空基线应使用 dengbao_general: %d", len(got))
	}
	// 无发现时全部未覆盖
	for _, r := range CheckCompliance(nil, "dbll_v2") {
		if r["status"] != "未覆盖" {
			t.Errorf("无发现时应全部未覆盖: %v", r)
		}
	}
}

func TestComplianceSeverityLabel(t *testing.T) {
	cases := map[string]string{
		"critical": "严重", "high": "高危", "medium": "中危", "low": "低危",
		"严重": "严重", "高危": "高危", "中危": "中危", "低危": "低危",
		"unknown": "中危", "": "中危",
	}
	for in, want := range cases {
		if got := complianceSeverityLabel(in); got != want {
			t.Errorf("complianceSeverityLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestScanner_ComplianceEnabled 用 golden 夹具验证引擎接入：与 Python ComplianceChecker
// 在同一份 findings 上的结果一致（dengbao_general：不符合 6 / 部分符合 2 / 未覆盖 63）。
func TestScanner_ComplianceEnabled(t *testing.T) {
	cfg := fixtureScanConfig(t, t.TempDir(), "standard")
	cfg.EnableCompliance = true
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	results, ok := report.ComplianceResults.([]map[string]any)
	if !ok {
		t.Fatalf("ComplianceResults 类型不符: %T", report.ComplianceResults)
	}
	if len(results) != 71 {
		t.Fatalf("dengbao_general 控制项 = %d, want 71", len(results))
	}
	counts := map[string]int{}
	byID := map[string]map[string]any{}
	for _, r := range results {
		counts[r["status"].(string)]++
		byID[r["id"].(string)] = r
	}
	if counts["不符合"] != 6 || counts["部分符合"] != 2 || counts["未覆盖"] != 63 {
		t.Errorf("状态统计不符: %v", counts)
	}
	if r := byID["8.1.3.4"]; r["status"] != "不符合" || r["severity"] != "高危" {
		t.Errorf("8.1.3.4 不符: %v", r)
	}
	if r := byID["8.1.4.4"]; r["severity"] != "严重" {
		t.Errorf("8.1.4.4 severity 不符: %v", r)
	}
	if r := byID["8.1.4.3"]; r["status"] != "部分符合" {
		t.Errorf("8.1.4.3 状态不符: %v", r)
	}
	if r := byID["8.1.4.10"]; r["status"] != "部分符合" {
		t.Errorf("8.1.4.10 状态不符: %v", r)
	}
	// 报告 JSON 渲染包含 compliance_results（非 null）
	rendered := RenderReportJSON(report)
	if rendered.ComplianceResults == nil {
		t.Error("RenderReportJSON 应输出 compliance_results")
	}
	// 未启用时为 null
	cfg2 := fixtureScanConfig(t, t.TempDir(), "standard")
	report2, err := (&Scanner{Config: cfg2}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report2.ComplianceResults != nil {
		t.Errorf("未启用合规检查时 compliance_results 应为 nil: %v", report2.ComplianceResults)
	}
}
