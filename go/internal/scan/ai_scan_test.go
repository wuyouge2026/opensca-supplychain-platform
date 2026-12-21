package scan

import (
	"context"
	"strings"
	"testing"
)

func TestAIMaliciousRule_PriorityAndFindings(t *testing.T) {
	comp := Component{Name: "lodash", Version: "4.17.20"}
	aiFinding := NewFinding()
	aiFinding.RuleID = "AI_MALICIOUS"
	aiFinding.RuleName = "AI 恶意包检测"
	aiFinding.Category = "malicious"
	aiFinding.Severity = "high"
	aiFinding.Description = "AI 检测到恶意包嫌疑: lodash (置信度: 93.0%)"
	aiFinding.Recommendation = "复核"
	aiFinding.ExtraData = map[string]any{"source": "ai_malicious", "ai_malicious_prob": 0.93}
	aiFinding.ComponentName = "lodash"
	aiFinding.ComponentVersion = "4.17.20"

	data := &RuleData{
		AIMaliciousEnabled:  true,
		AIMaliciousFindings: map[string][]Finding{aiComponentKey("lodash", "4.17.20"): {aiFinding}},
		CustomRules: []CustomRule{
			{RuleID: "C-20", RuleName: "p20", Category: "custom", Severity: "medium", Priority: 20, MatchType: "component_name", MatchPattern: "lodash", MatchMode: "exact"},
			{RuleID: "C-30", RuleName: "p30", Category: "custom", Severity: "medium", Priority: 30, MatchType: "component_name", MatchPattern: "lodash", MatchMode: "exact"},
		},
	}
	findings := data.AnalyzeComponent(comp, []Component{comp}, RuleFlags{})
	if len(findings) != 3 {
		t.Fatalf("期望 3 条发现，实际 %d: %+v", len(findings), findings)
	}
	order := []string{findings[0].RuleID, findings[1].RuleID, findings[2].RuleID}
	if strings.Join(order, ",") != "C-20,AI_MALICIOUS,C-30" {
		t.Errorf("AI 规则应按 priority=25 位于 20 与 30 之间: %v", order)
	}
	ai := findings[1]
	if ai.Category != "malicious" || ai.Severity != "high" || ai.ExtraData["source"] != "ai_malicious" {
		t.Errorf("AI finding 字段不符: %+v", ai)
	}
}

func TestScanner_AIMaliciousAdapter(t *testing.T) {
	outDir := t.TempDir()
	cfg := fixtureScanConfig(t, outDir, "standard")
	cfg.EnableAI = true
	cfg.AIModelPath = "/models/fine-tuned"
	cfg.AIThreshold = 0.8

	aiCalls := 0
	var aiComp Component
	cfg.AIMaliciousScan = func(ctx context.Context, components []Component, modelPath string, threshold float64) ([]Finding, map[string]any, string, error) {
		aiCalls++
		if modelPath != "/models/fine-tuned" || threshold != 0.8 {
			t.Errorf("AI 适配器参数不符: model=%q threshold=%v", modelPath, threshold)
		}
		for _, c := range components {
			if c.Name == "lodash" {
				aiComp = c
				break
			}
		}
		if aiComp.Name == "" && len(components) > 0 {
			aiComp = components[0]
		}
		f := NewFinding()
		f.RuleID = "AI_MALICIOUS"
		f.RuleName = "AI 恶意包检测"
		f.Category = "malicious"
		f.Severity = "high"
		f.Description = "AI 检测到恶意包嫌疑: " + aiComp.Name
		f.Recommendation = "复核"
		f.ExtraData = map[string]any{"source": "ai_malicious", "ai_malicious_prob": 0.93}
		f.ComponentName = aiComp.Name
		f.ComponentVersion = aiComp.Version
		return []Finding{f}, map[string]any{
			"rule_id": "AI_MALICIOUS", "state": "ready", "hits": 1,
		}, "", nil
	}

	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if aiCalls != 1 || aiComp.Name == "" {
		t.Fatalf("AI 适配器调用不符: calls=%d comp=%+v", aiCalls, aiComp)
	}

	foundAI := false
	for _, f := range report.AllFindings {
		if f.RuleID == "AI_MALICIOUS" {
			foundAI = true
			if f.ComponentName != aiComp.Name || f.Category != "malicious" {
				t.Errorf("AI 发现合并字段不符: %+v", f)
			}
		}
	}
	if !foundAI {
		t.Errorf("报告未包含 AI_MALICIOUS 发现")
	}
	status, _ := report.DetectorStatus["AI_MALICIOUS"].(map[string]any)
	if status == nil || status["state"] != "ready" {
		t.Errorf("detector_status 未写入 AI_MALICIOUS: %+v", report.DetectorStatus)
	}

}

func TestExtractVersionRanges_AppliesAndDegrades(t *testing.T) {
	var gotItems []VersionRangeItem
	var gotEnable bool
	var gotKey, gotEndpoint string
	cfg := &Config{
		EnableLLM: true, LLMAPIKey: "sk-test", LLMEndpoint: "https://llm.example.invalid/v1",
		VersionRangeScan: func(ctx context.Context, items []VersionRangeItem, enableLLM bool, llmAPIKey, llmEndpoint string) ([]VersionRangeResult, string, error) {
			gotItems = items
			gotEnable, gotKey, gotEndpoint = enableLLM, llmAPIKey, llmEndpoint
			out := make([]VersionRangeResult, len(items))
			for i := range items {
				out[i] = VersionRangeResult{AffectedVersion: "1.0.0 - 2.0.0", Source: "regex"}
			}
			out[len(out)-1].Error = "LLM 出口未放行"
			return out, "", nil
		},
	}
	st := &scanState{cfg: cfg}
	vulns := []Vulnerability{
		{ID: "V1", Description: "versions 1.0.0 through 2.0.0 are affected"},
		{ID: "V2", Description: "", AffectedVersion: ""},
		{ID: "V3", Description: "already set", AffectedVersion: "0.1.0"},
		{ID: "V4", Description: "unparseable description"},
	}
	out := st.extractVersionRanges(context.Background(), vulns)
	if len(gotItems) != 2 || gotItems[0].Description != vulns[0].Description || gotItems[1].Description != vulns[3].Description {
		t.Errorf("只有空 affected_version 且有描述的漏洞应送抽取: %+v", gotItems)
	}
	if !gotEnable || gotKey != "sk-test" || gotEndpoint != "https://llm.example.invalid/v1" {
		t.Errorf("LLM 参数未透传: enable=%v key=%q endpoint=%q", gotEnable, gotKey, gotEndpoint)
	}
	if out[0].AffectedVersion != "1.0.0 - 2.0.0" || out[3].AffectedVersion != "1.0.0 - 2.0.0" {
		t.Errorf("affected_version 未回填: %+v", out)
	}
	if out[2].AffectedVersion != "0.1.0" {
		t.Errorf("已有 affected_version 不应被覆盖: %+v", out[2])
	}
	if len(vulns[0:1]) != 1 || vulns[0].AffectedVersion != "" {
		t.Errorf("不应原地修改入参切片: %+v", vulns[0])
	}
	foundDeg := false
	for _, d := range st.degradations {
		if d.Engine == "version_range" {
			foundDeg = true
		}
	}
	if !foundDeg {
		t.Errorf("LLM 抽取失败应记降级: %+v", st.degradations)
	}

	// 适配器错误：不修改漏洞并记录降级
	errSt := &scanState{cfg: &Config{VersionRangeScan: func(ctx context.Context, items []VersionRangeItem, _ bool, _, _ string) ([]VersionRangeResult, string, error) {
		return nil, "", context.DeadlineExceeded
	}}}
	errOut := errSt.extractVersionRanges(context.Background(), []Vulnerability{{ID: "X", Description: "desc"}})
	if errOut[0].AffectedVersion != "" || len(errSt.degradations) == 0 || errSt.degradations[0].Engine != "version_range" {
		t.Errorf("适配器错误应降级且不改结果: %+v deg=%+v", errOut, errSt.degradations)
	}
}

func TestScanner_AIMaliciousNilAdapterDegradesHonestly(t *testing.T) {
	cfg := Config{
		ProjectPath: "testdata/project",
		OutputDir:   t.TempDir(),
		RulesDir:    "testdata/rules",
		EnableAI:    true,
		AIModelPath: "/models/fine-tuned",
		AIThreshold: 0.8,
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("适配器缺失不应使扫描失败: %v", err)
	}
	status, _ := report.DetectorStatus["AI_MALICIOUS"].(map[string]any)
	if status == nil || status["state"] != "unavailable" || !strings.Contains(strings.TrimSpace(getStr(status, "reason", "")), "适配器未配置") {
		t.Errorf("缺少适配器应写入 unavailable 状态: %+v", status)
	}
	found := false
	if list, ok := report.DetectorStatus["degradations"].([]map[string]any); ok {
		for _, m := range list {
			if m["engine"] == "ai_malicious" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("缺少 ai_malicious 降级记录: %#v", report.DetectorStatus["degradations"])
	}
}
