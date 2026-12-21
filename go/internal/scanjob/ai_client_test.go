package scanjob

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"opensca/go/internal/scan"
)

func TestScanAIMalicious_CallsSidecar(t *testing.T) {
	t.Setenv("OPENSCA_AI_URL", "")
	t.Setenv("OPENSCA_INTERNAL_TOKEN", "")
	var gotPath, gotToken string
	var gotReq aiMaliciousRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Internal-Token")
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"findings":[{"rule_id":"AI_MALICIOUS","rule_name":"AI 恶意包检测","category":"malicious","severity":"high","description":"d","component_name":"evil-pkg","component_version":"1.0.0","extra_data":{"source":"ai_malicious"},"status":"open"}],"detector_status":{"rule_id":"AI_MALICIOUS","state":"ready","hits":1}}`))
	}))
	defer ts.Close()
	runner := &ScanRunner{AIURL: ts.URL, InternalToken: "tok"}
	findings, status, skip, err := runner.scanAIMalicious(context.Background(), []scan.Component{
		{Name: "evil-pkg", Version: "1.0.0", Vendor: "x", Purl: "pkg:npm/evil-pkg@1.0.0"},
	}, "/models/fine-tuned", 0.7)
	if err != nil {
		t.Fatalf("scanAIMalicious: %v", err)
	}
	if gotPath != "/api/internal/ai/malicious" || gotToken != "tok" {
		t.Errorf("请求头/路径不符: path=%q token=%q", gotPath, gotToken)
	}
	if gotReq.ModelPath != "/models/fine-tuned" || gotReq.Threshold != 0.7 || len(gotReq.Components) != 1 || gotReq.Components[0].Name != "evil-pkg" {
		t.Errorf("请求体不符: %+v", gotReq)
	}
	if len(findings) != 1 || findings[0].RuleID != "AI_MALICIOUS" || findings[0].Severity != "high" || findings[0].ExtraData["source"] != "ai_malicious" {
		t.Errorf("findings 解析不符: %+v", findings)
	}
	if skip != "" || status["state"] != "ready" {
		t.Errorf("status/skip 不符: status=%v skip=%q", status, skip)
	}
}

func TestScanVersionRanges_CallsSidecarAndErrors(t *testing.T) {
	t.Setenv("OPENSCA_AI_URL", "")
	t.Setenv("OPENSCA_INTERNAL_TOKEN", "")
	var gotPath string
	var gotReq aiVersionRangeRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"affected_version":"1.0.0 - 2.0.0","source":"regex"},{"affected_version":"","source":"none","error":"LLM 出口未放行"}]}`))
	}))
	defer ts.Close()
	runner := &ScanRunner{AIURL: ts.URL}
	results, skip, err := runner.scanVersionRanges(context.Background(), []scan.VersionRangeItem{
		{Description: "versions 1.0.0 through 2.0.0 are affected"},
		{Description: "unparseable"},
	}, true, "sk-test", "https://llm.example.invalid/v1")
	if err != nil || skip != "" {
		t.Fatalf("scanVersionRanges: err=%v skip=%q", err, skip)
	}
	if gotPath != "/api/internal/ai/version-ranges" {
		t.Errorf("path = %q", gotPath)
	}
	if !gotReq.EnableLLM || gotReq.LLMAPIKey != "sk-test" || gotReq.LLMEndpoint != "https://llm.example.invalid/v1" || len(gotReq.Items) != 2 {
		t.Errorf("请求体不符: %+v", gotReq)
	}
	if len(results) != 2 || results[0].AffectedVersion != "1.0.0 - 2.0.0" || results[0].Source != "regex" || results[1].Error == "" {
		t.Errorf("响应解析不符: %+v", results)
	}

	// 空列表不调用 sidecar
	emptyRunner := &ScanRunner{}
	if r, _, err := emptyRunner.scanVersionRanges(context.Background(), nil, false, "", ""); err != nil || len(r) != 0 {
		t.Errorf("空列表应直接返回: %v %v", r, err)
	}

	// 未配置 AIURL 报错
	if _, _, err := emptyRunner.scanVersionRanges(context.Background(), []scan.VersionRangeItem{{Description: "x"}}, false, "", ""); err == nil || !strings.Contains(err.Error(), "OPENSCA_AI_URL") {
		t.Errorf("未配置 AIURL 应报错: %v", err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"detail":"ai_model_path 不在允许的模型目录内"}`))
	}))
	defer bad.Close()
	if _, _, _, err := (&ScanRunner{AIURL: bad.URL}).scanAIMalicious(context.Background(), nil, "/tmp/x", 0.8); err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Errorf("非 2xx 应返回可读错误: %v", err)
	}
}
