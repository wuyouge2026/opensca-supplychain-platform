package scanjob

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScanDepReach_CallsSidecar(t *testing.T) {
	var gotPath, gotToken string
	var gotReq depReachScanRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Internal-Token")
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"findings":[{"id":"CVE-2024-0001","package_name":"requests","severity":"high"}],"skipped_reason":"","elapsed_ms":12}`))
	}))
	defer ts.Close()

	runner := &ScanRunner{AIURL: ts.URL, InternalToken: "tok"}
	items, skip, err := runner.scanDepReach(context.Background(),
		"/app/data/scan-work/opensca-scan-go-1/project", "/usr/local/lib/python3.13/site-packages")
	if err != nil {
		t.Fatalf("scanDepReach: %v", err)
	}
	if gotPath != "/api/internal/depreach/scan" {
		t.Errorf("path = %q", gotPath)
	}
	if gotToken != "tok" {
		t.Errorf("X-Internal-Token = %q, want tok", gotToken)
	}
	if gotReq.ProjectPath != "/app/data/scan-work/opensca-scan-go-1/project" || gotReq.DepreachPath != "/usr/local/lib/python3.13/site-packages" {
		t.Errorf("请求体不符: %+v", gotReq)
	}
	if len(items) != 1 || items[0]["id"] != "CVE-2024-0001" || skip != "" {
		t.Errorf("响应解析不符: items=%v skip=%q", items, skip)
	}
}

func TestScanDepReach_SkipAndErrors(t *testing.T) {
	t.Setenv("OPENSCA_AI_URL", "")
	t.Setenv("OPENSCA_INTERNAL_TOKEN", "")

	// 未配置地址
	if _, _, err := (&ScanRunner{}).scanDepReach(context.Background(), "/p", ""); err == nil || !strings.Contains(err.Error(), "OPENSCA_AI_URL") {
		t.Errorf("未配置 AIURL 应报错: %v", err)
	}

	newServer := func(status int, body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
	}

	skipSrv := newServer(http.StatusOK, `{"findings":[],"skipped_reason":"DepReach 扫描失败: Only Python projects are supported"}`)
	defer skipSrv.Close()
	items, skip, err := (&ScanRunner{AIURL: skipSrv.URL}).scanDepReach(context.Background(), "/p", "")
	if err != nil || len(items) != 0 || !strings.Contains(skip, "Only Python projects") {
		t.Errorf("skipped_reason 应原样返回: items=%v skip=%q err=%v", items, skip, err)
	}

	badSrv := newServer(http.StatusBadRequest, `{"detail":"project_path 不在允许的扫描工作目录内"}`)
	defer badSrv.Close()
	if _, _, err := (&ScanRunner{AIURL: badSrv.URL}).scanDepReach(context.Background(), "/etc", ""); err == nil ||
		!strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "project_path") {
		t.Errorf("非 2xx 应返回可读错误: %v", err)
	}

	invalidSrv := newServer(http.StatusOK, `not-json`)
	defer invalidSrv.Close()
	if _, _, err := (&ScanRunner{AIURL: invalidSrv.URL}).scanDepReach(context.Background(), "/p", ""); err == nil ||
		!strings.Contains(err.Error(), "解析") {
		t.Errorf("非法 JSON 应报错: %v", err)
	}
}
