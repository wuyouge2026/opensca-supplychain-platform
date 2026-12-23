package scan

import (
	"context"
	"encoding/json"
	"testing"
)

// TestInternalReportJSON_Shape 校验供 opensca-doc sidecar 渲染的内部模型形态：
// 字段名必须匹配 Python Report/EnhancedComponent/Finding 模型（enhanced_components、
// all_findings、sbom_entries、dimension_scores...），而不是 JSONRenderer 形态。
func TestInternalReportJSON_Shape(t *testing.T) {
	t.Setenv("OPENSCA_LIBPACK_ROOT", "")
	cfg := fixtureScanConfig(t, t.TempDir(), "standard")
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	payload := InternalReportJSON(report)
	if payload["project_name"] != "project" || payload["overall_level"] != "High" || payload["overall_score"] != 68.36 {
		t.Errorf("顶层字段不符: project=%v level=%v score=%v", payload["project_name"], payload["overall_level"], payload["overall_score"])
	}
	if payload["total_components"] != 7 || payload["vulnerable_components"] != 3 {
		t.Errorf("组件统计不符: %v / %v", payload["total_components"], payload["vulnerable_components"])
	}
	for _, forbidden := range []string{"components", "summary", "findings", "engine", "schemaVersion", "risk_level_distribution"} {
		if _, exists := payload[forbidden]; exists {
			t.Errorf("内部模型负载不应包含 JSONRenderer 字段 %q", forbidden)
		}
	}
	comps, _ := payload["enhanced_components"].([]map[string]any)
	if len(comps) != 7 {
		t.Fatalf("enhanced_components = %d, want 7", len(comps))
	}
	first := comps[0]
	comp, _ := first["component"].(map[string]any)
	if comp == nil || comp["name"] == "" || comp["version"] == "" {
		t.Errorf("enhanced_components[0].component 结构不符: %v", first)
	}
	if _, ok := comp["raw_metadata"].(map[string]any); !ok {
		t.Errorf("component.raw_metadata 应为对象: %v", comp["raw_metadata"])
	}
	if _, ok := first["matched_vulnerabilities"].([]map[string]any); !ok {
		t.Errorf("matched_vulnerabilities 类型不符: %T", first["matched_vulnerabilities"])
	}
	if fs, _ := first["findings"].([]map[string]any); len(fs) == 0 {
		t.Errorf("enhanced_components[0].findings 不应为空")
	}
	allFindings, _ := payload["all_findings"].([]map[string]any)
	if len(allFindings) != 29 {
		t.Errorf("all_findings = %d, want 29", len(allFindings))
	}
	f0 := allFindings[0]
	for _, key := range []string{"rule_id", "rule_name", "category", "severity", "description", "recommendation", "extra_data", "component_name", "component_version", "status"} {
		if _, ok := f0[key]; !ok {
			t.Errorf("finding 缺少字段 %s: %v", key, f0)
		}
	}
	if _, ok := f0["schemaVersion"]; ok {
		t.Errorf("内部模型 finding 不应携带 schemaVersion: %v", f0)
	}
	sbom, _ := payload["sbom_entries"].([]map[string]any)
	if len(sbom) != 7 {
		t.Errorf("sbom_entries = %d, want 7", len(sbom))
	}
	dims, _ := payload["dimension_scores"].(map[string]any)
	for _, key := range []string{"vulnerability_density", "exploit_difficulty", "malicious_risk", "license_risk", "source_risk", "version_policy", "deprecated"} {
		if _, ok := dims[key]; !ok {
			t.Errorf("dimension_scores 缺少 %s: %v", key, dims)
		}
	}
	coverage, _ := payload["engine_coverage"].([]map[string]any)
	if len(coverage) != 18 {
		t.Errorf("engine_coverage = %d, want 18", len(coverage))
	}
	// 必须可 JSON 序列化（非 NaN/不可编码类型）
	if _, err := json.Marshal(payload); err != nil {
		t.Errorf("InternalReportJSON 无法序列化: %v", err)
	}
	// nil report 安全
	if got := InternalReportJSON(nil); len(got) != 0 {
		t.Errorf("nil report 应返回空对象: %v", got)
	}
}
