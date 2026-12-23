package scan

import (
	"context"
	"encoding/json"
	"testing"
)

func TestCheckReachabilityFromExtra(t *testing.T) {
	mk := func(extra map[string]any) Finding {
		f := NewFinding()
		f.ExtraData = extra
		return f
	}
	cases := []struct {
		name  string
		extra map[string]any
		want  *bool
	}{
		{"depreach reachable", map[string]any{"source": "depreach", "reachability": map[string]any{"p": map[string]any{"is_reachable": true}, "q": map[string]any{"is_reachable": false}}}, boolPtr(true)},
		{"depreach unreachable", map[string]any{"source": "depreach", "reachability": map[string]any{"p": map[string]any{"is_reachable": false}}}, boolPtr(false)},
		{"depreach empty reachability", map[string]any{"source": "depreach", "reachability": map[string]any{}}, nil},
		{"osv called true", map[string]any{"source": "osv-scanner", "is_called": true}, boolPtr(true)},
		{"osv called false", map[string]any{"source": "osv-scanner", "is_called": false}, boolPtr(false)},
		{"osv no call analysis", map[string]any{"source": "osv-scanner"}, nil},
		{"trivy unknown", map[string]any{"source": "trivy"}, nil},
		{"no source", map[string]any{}, nil},
	}
	for _, tc := range cases {
		got := checkReachabilityFromExtra(mk(tc.extra))
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: got=%v want=%v", tc.name, fmtBoolPtr(got), fmtBoolPtr(tc.want))
		}
	}
}

func boolPtr(v bool) *bool { return &v }

func fmtBoolPtr(p *bool) string {
	if p == nil {
		return "nil"
	}
	if *p {
		return "true"
	}
	return "false"
}

func TestSummarizeFinding(t *testing.T) {
	mk := func(category, severity, comp, desc string) Finding {
		f := NewFinding()
		f.Category, f.Severity, f.ComponentName, f.Description = category, severity, comp, desc
		return f
	}
	cases := []struct {
		f    Finding
		want string
	}{
		{mk("vulnerability", "medium", "log4j-core", "组件 log4j-core (2.14.1) 命中国内漏洞库: 某漏洞"), "log4j-core 存在中危漏洞：组件 log4j-core (2.14.1) 命中国内漏洞库: 某漏洞"},
		{mk("malicious", "high", "requesrs", "desc"), "检测到高危恶意包：requesrs"},
		{mk("license", "low", "pkg", "许可证问题"), "pkg 许可证合规问题：许可证问题"},
		{mk("code_quality", "info", "pkg", "代码问题"), "pkg 代码质量问题：代码问题"},
		{mk("cicd", "critical", "ci.yml", "workflow 问题"), "ci.yml：workflow 问题"},
		{mk("vulnerability", "weird", "", ""), "未知组件 存在weird漏洞："},
	}
	for _, tc := range cases {
		if got := SummarizeFinding(tc.f); got != tc.want {
			t.Errorf("SummarizeFinding(%+v) = %q, want %q", tc.f, got, tc.want)
		}
	}
	// 描述截断到 50 个字符（rune）
	longDesc := ""
	for i := 0; i < 60; i++ {
		longDesc += "字"
	}
	got := SummarizeFinding(mk("license", "high", "pkg", longDesc))
	if want := "pkg 许可证合规问题：" + longDesc[:50*len("字")]; got != want {
		t.Errorf("描述截断不符: %q", got)
	}
}

func TestGenerateExecutiveSummary_ReachableBoostAndPriority(t *testing.T) {
	mk := func(rule, severity, comp, ver, desc, rec string, extra map[string]any) Finding {
		f := NewFinding()
		f.RuleID, f.Severity, f.ComponentName, f.ComponentVersion, f.Description, f.Recommendation = rule, severity, comp, ver, desc, rec
		f.ExtraData = extra
		return f
	}
	report := &Report{
		TotalComponents: 3,
		OverallScore:    70,
		AllFindings: []Finding{
			// base 75 × 可达性 1.2 = 90 → P0
			mk("X1", "high", "a", "1.0", "d1", "fix a", map[string]any{"base_score": 75, "source": "osv-scanner", "is_called": true}),
			mk("X2", "high", "b", "2.0", "d2", "fix b", map[string]any{"base_score": 80, "source": "trivy"}),
			// base 95 无建议 → 排第一；无建议不进 recommendations
			mk("X3", "critical", "c", "3.0", "d3", "", map[string]any{"base_score": 95}),
		},
	}
	out := GenerateExecutiveSummary(report, 3)
	top, _ := out["top_risks"].([]map[string]any)
	if len(top) != 3 {
		t.Fatalf("top_risks = %d, want 3", len(top))
	}
	if top[0]["id"] != "X3" || top[0]["score"] != 95.0 || top[0]["reachable"] != nil {
		t.Errorf("top[0] 不符: %v", top[0])
	}
	if top[1]["id"] != "X1" || top[1]["score"] != 90.0 || top[1]["reachable"] != true {
		t.Errorf("top[1] 不符: %v", top[1])
	}
	if top[2]["id"] != "X2" || top[2]["score"] != 80.0 || top[2]["reachable"] != nil {
		t.Errorf("top[2] 不符: %v", top[2])
	}
	if top[1]["component"] != "a@1.0" || top[1]["severity"] != "high" {
		t.Errorf("top[1] 字段不符: %v", top[1])
	}
	recs, _ := out["recommendations"].([]map[string]any)
	if len(recs) != 2 {
		t.Fatalf("recommendations = %d, want 2（X3 无建议）: %v", len(recs), recs)
	}
	if recs[0]["priority"] != "P0" || recs[0]["component"] != "a@1.0" || recs[0]["suggestion"] != "fix a" || recs[0]["reachable"] != true {
		t.Errorf("recs[0] 不符: %v", recs[0])
	}
	if recs[1]["priority"] != "P1" || recs[1]["reachable"] != nil {
		t.Errorf("recs[1] 不符: %v", recs[1])
	}
	summary := out["summary"].(string)
	if !containsText(summary, "其中 1 个为可达漏洞，建议优先修复。") {
		t.Errorf("summary 缺少可达提示: %q", summary)
	}
	if out["summarySource"] != "template" || out["promptVersion"] != "v2" {
		t.Errorf("摘要元数据不符: %v / %v", out["summarySource"], out["promptVersion"])
	}

	// topN=2 只取前 2；topN=0 默认 3
	if got := GenerateExecutiveSummary(report, 2)["top_risks"].([]map[string]any); len(got) != 2 {
		t.Errorf("topN=2 未生效: %d", len(got))
	}
	if got := GenerateExecutiveSummary(report, 0)["top_risks"].([]map[string]any); len(got) != 3 {
		t.Errorf("topN=0 应默认 3: %d", len(got))
	}
}

func TestGenerateExecutiveSummary_Empty(t *testing.T) {
	out := GenerateExecutiveSummary(&Report{}, 3)
	if out["summary"] != "本次扫描评估了 0 个组件，发现 0 个风险项。 综合风险评分 0.0/100（无风险）。 建议按 P0→P1→P2 优先级顺序处理修复事项。" {
		t.Errorf("空报告 summary 不符: %q", out["summary"])
	}
	top := out["top_risks"].([]map[string]any)
	recs := out["recommendations"].([]map[string]any)
	if top == nil || len(top) != 0 || recs == nil || len(recs) != 0 {
		t.Errorf("空报告应输出非 nil 空数组: %v / %v", top, recs)
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("无法序列化: %v", err)
	}
	var back map[string]any
	_ = json.Unmarshal(data, &back)
	if _, ok := back["top_risks"].([]any); !ok {
		t.Errorf("top_risks 应序列化为数组: %s", data)
	}
}

// TestGenerateExecutiveSummary_ParityWithPython 在 golden 夹具上与 Python
// RiskSummarizer.generate_executive_summary 的输出逐字段比对。
func TestGenerateExecutiveSummary_ParityWithPython(t *testing.T) {
	cfg := fixtureScanConfig(t, t.TempDir(), "standard")
	cfg.EnableSummary = true
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	es, ok := report.ExecutiveSummary.(map[string]any)
	if !ok {
		t.Fatalf("ExecutiveSummary 类型不符: %T", report.ExecutiveSummary)
	}
	wantSummary := "本次扫描评估了 7 个组件，发现 29 个风险项。 综合风险评分 68.4/100（高风险）。 其中 1 个为可达漏洞，建议优先修复。 建议按 P0→P1→P2 优先级顺序处理修复事项。"
	if es["summary"] != wantSummary {
		t.Errorf("summary 不符:\n got=%q\nwant=%q", es["summary"], wantSummary)
	}
	if es["promptVersion"] != "v2" || es["summarySource"] != "template" {
		t.Errorf("元数据不符: %v / %v", es["promptVersion"], es["summarySource"])
	}
	top, _ := es["top_risks"].([]map[string]any)
	wantTop := []struct {
		id, comp, sev string
		score         float64
		reachable     any
	}{
		{"CVE-2021-44228", "log4j-core@2.14.1", "critical", 85, false},
		{"CVE-2024-0001", "requests@2.25.0", "high", 84, true},
		{"CVE-2021-23337", "lodash@4.17.21-beta.1", "high", 70, nil},
	}
	if len(top) != len(wantTop) {
		t.Fatalf("top_risks = %d, want %d: %v", len(top), len(wantTop), top)
	}
	for i, w := range wantTop {
		got := top[i]
		if got["id"] != w.id || got["component"] != w.comp || got["severity"] != w.sev || got["score"] != w.score || got["reachable"] != w.reachable {
			t.Errorf("top_risks[%d] = %v, want %+v", i, got, w)
		}
	}
	recs, _ := es["recommendations"].([]map[string]any)
	wantRecs := []struct {
		priority, component, issue, suggestion string
		reachable                              any
	}{
		{"P0", "log4j-core@2.14.1", "[OSV-Scanner][NOT_CALLED] JNDI lookup remote code execution. - log4j-core@2.14.1", "升级 log4j-core 2.14.1 至 2.15.0, 2.12.2", false},
		{"P1", "requests@2.25.0", "[OSV-Scanner][CALLED] Detailed description of the requests vulnerability. - requests@2.25.0", "升级 requests 2.25.0 至 2.32.0", true},
		{"P1", "lodash@4.17.21-beta.1", "[Trivy] Command Injection in lodash - lodash@4.17.21-beta.1", "升级 lodash 至 4.17.21", nil},
	}
	if len(recs) != len(wantRecs) {
		t.Fatalf("recommendations = %d, want %d: %v", len(recs), len(wantRecs), recs)
	}
	for i, w := range wantRecs {
		got := recs[i]
		if got["priority"] != w.priority || got["component"] != w.component || got["issue"] != w.issue ||
			got["suggestion"] != w.suggestion || got["reachable"] != w.reachable {
			t.Errorf("recommendations[%d] = %v, want %+v", i, got, w)
		}
	}
	// 报告 JSON 渲染包含 executive_summary；未启用时为 null
	if RenderReportJSON(report).ExecutiveSummary == nil {
		t.Error("RenderReportJSON 应输出 executive_summary")
	}
	cfg2 := fixtureScanConfig(t, t.TempDir(), "standard")
	report2, err := (&Scanner{Config: cfg2}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report2.ExecutiveSummary != nil {
		t.Errorf("未启用摘要时 executive_summary 应为 nil: %v", report2.ExecutiveSummary)
	}
}
