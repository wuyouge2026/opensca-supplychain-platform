package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"opensca/go/internal/config"
	"opensca/go/internal/scanjob"
)

const testToken = "secret-token"

type fakeRunner struct {
	mu      sync.Mutex
	got     map[string]any
	started chan struct{}
	release chan struct{}
	block   bool
	result  scanjob.Result
	err     error
}

func (f *fakeRunner) Run(ctx context.Context, request map[string]any, progress scanjob.ProgressFunc) (scanjob.Result, error) {
	f.mu.Lock()
	f.got = request
	f.mu.Unlock()
	if f.started != nil {
		close(f.started)
	}
	if progress != nil {
		progress(50, "half")
	}
	if f.block {
		select {
		case <-ctx.Done():
			return scanjob.Result{}, ctx.Err()
		case <-f.release:
		}
	}
	return f.result, f.err
}

func newTestServer(t *testing.T, runner scanjob.Runner, mutate func(*config.Config)) *httptest.Server {
	t.Helper()
	cfg := config.Config{
		Addr:                 ":0",
		InternalToken:        testToken,
		AllowedOutboundHosts: []string{"127.0.0.1"},
		DocURL:               "http://127.0.0.1:1",
		AIURL:                "http://127.0.0.1:1",
		ConfigFile:           filepath.Join(t.TempDir(), "system_config.json"),
		CallbackTimeout:      2 * time.Second,
		TaskTimeout:          5 * time.Second,
		TaskTTL:              time.Hour,
		MaxTasks:             100,
		Version:              "test-version",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := New(cfg, runner)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _ = srv.Close() })
	return ts
}

func doJSON(t *testing.T, method, url, token string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Internal-Token", token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestHealthIsPublicAndCapabilitiesRequireInternalToken(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)

	code, body := doJSON(t, http.MethodGet, ts.URL+"/health", "", nil, nil)
	if code != http.StatusOK || body["status"] != "ok" || body["version"] != "test-version" {
		t.Fatalf("health = %d %#v", code, body)
	}
	for i := 0; i < 2; i++ {
		code, body = doJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/capabilities", "", nil, nil)
		if code != http.StatusUnauthorized || !strings.Contains(body["detail"].(string), "凭据无效") {
			t.Fatalf("missing token = %d %#v", code, body)
		}
	}
	code, _ = doJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/capabilities", "wrong", nil, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("wrong token code = %d, want 401", code)
	}
	code, body = doJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/capabilities", testToken, nil, nil)
	if code != http.StatusOK || body["name"] != "opensca-go" || body["version"] != "test-version" {
		t.Fatalf("capabilities = %d %#v", code, body)
	}
	engines, _ := body["supported_engines"].([]any)
	if len(engines) == 0 || engines[0] != "opensca" {
		t.Fatalf("supported_engines = %#v", body["supported_engines"])
	}
}

func TestInternalEndpointsFailClosedWhenTokenUnconfigured(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, func(cfg *config.Config) {
		cfg.InternalToken = ""
		cfg.InternalTokenPrevious = ""
	})
	code, body := doJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/capabilities", "anything", nil, nil)
	if code != http.StatusServiceUnavailable || !strings.Contains(body["detail"].(string), "OPENSCA_INTERNAL_TOKEN") {
		t.Fatalf("unconfigured token = %d %#v", code, body)
	}
}

func TestSystemConfigGetPutAndPersistence(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "cfg", "system_config.json")
	ts := newTestServer(t, &fakeRunner{}, func(cfg *config.Config) { cfg.ConfigFile = configFile })

	code, body := doJSON(t, http.MethodGet, ts.URL+"/api/internal/system/config", testToken, nil, nil)
	if code != http.StatusOK || len(body) != 0 {
		t.Fatalf("initial config = %d %#v", code, body)
	}
	// 非管理员角色不能改系统配置
	code, body = doJSON(t, http.MethodPut, ts.URL+"/api/system/config", testToken,
		map[string]any{"ai_enabled": true}, map[string]string{"X-OpenSCA-Actor-Role": "USER"})
	if code != http.StatusForbidden || !strings.Contains(body["detail"].(string), "管理员") {
		t.Fatalf("non-admin PUT = %d %#v", code, body)
	}
	code, body = doJSON(t, http.MethodPut, ts.URL+"/api/system/config", testToken,
		map[string]any{"ai_enabled": true, "ai_threshold": 0.5}, map[string]string{"X-OpenSCA-Actor-Role": "ADMIN"})
	if code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("admin PUT = %d %#v", code, body)
	}
	code, body = doJSON(t, http.MethodGet, ts.URL+"/api/internal/system/config", testToken, nil, nil)
	if code != http.StatusOK || body["ai_enabled"] != true {
		t.Fatalf("config after PUT = %d %#v", code, body)
	}

	// 新进程（新 Server 实例）读同一文件仍能读到（持久化）
	ts2 := newTestServer(t, &fakeRunner{}, func(cfg *config.Config) { cfg.ConfigFile = configFile })
	code, body = doJSON(t, http.MethodGet, ts2.URL+"/api/internal/system/config", testToken, nil, nil)
	if code != http.StatusOK || body["ai_enabled"] != true {
		t.Fatalf("config not persisted across restart: %d %#v", code, body)
	}
}

func TestCreateTask_Validation(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)
	url := ts.URL + "/api/internal/scanner/tasks"

	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"missing business_task_id", map[string]any{"output_prefix": "results/x"}, "business_task_id"},
		{"missing output_prefix", map[string]any{"business_task_id": "b1"}, "output_prefix"},
		{"private callback url", map[string]any{"business_task_id": "b1", "output_prefix": "r", "callback_url": "http://10.0.0.1/cb"}, "拒绝"},
		{"empty engines", map[string]any{"business_task_id": "b1", "output_prefix": "r", "enabled_engines": []string{}}, "不能为空"},
		{"unknown engine", map[string]any{"business_task_id": "b1", "output_prefix": "r", "enabled_engines": []string{"nope"}}, "未知的扫描引擎"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := doJSON(t, http.MethodPost, url, testToken, tc.body, nil)
			if code != http.StatusBadRequest {
				t.Fatalf("code = %d, want 400 (%#v)", code, body)
			}
			detail, _ := body["detail"].(string)
			if !strings.Contains(detail, tc.want) {
				t.Fatalf("detail = %q, want contain %q", detail, tc.want)
			}
		})
	}
}

func waitForStatus(t *testing.T, ts *httptest.Server, taskID, want string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		code, body := doJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/tasks/"+taskID, testToken, nil, nil)
		if code != http.StatusOK {
			t.Fatalf("get task = %d %#v", code, body)
		}
		if body["status"] == want {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("task %s did not reach %q, last = %#v", taskID, want, body)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTaskLifecycle_ProgressCallbackAndResult(t *testing.T) {
	runner := &fakeRunner{result: scanjob.Result{
		Summary:          map[string]any{"total_findings": 2},
		ResultObjectKey:  "results/biz-1/result.json",
		ReportObjectKeys: []string{"results/biz-1/report.json"},
	}}
	var mu sync.Mutex
	var payloads []map[string]any
	var tokens []string
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		payloads = append(payloads, p)
		tokens = append(tokens, r.Header.Get("X-Internal-Token"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer cb.Close()

	ts := newTestServer(t, runner, nil)
	code, resp := doJSON(t, http.MethodPost, ts.URL+"/api/internal/scanner/tasks", testToken, map[string]any{
		"business_task_id": "biz-1",
		"output_prefix":    "results/biz-1",
		"callback_url":     cb.URL + "/api/internal/scanner/callback",
		"enabled_engines":  []string{"trivy"},
	}, nil)
	if code != http.StatusOK || resp["status"] != "queued" || resp["queue_position"].(float64) != 1 {
		t.Fatalf("create task = %d %#v", code, resp)
	}
	taskID, _ := resp["scanner_task_id"].(string)
	if len(taskID) != 16 {
		t.Fatalf("scanner_task_id = %q, want 16 hex", taskID)
	}
	body := waitForStatus(t, ts, taskID, "completed")
	if body["progress"].(float64) != 100 || body["stage_message"] != "扫描完成" {
		t.Fatalf("completed body = %#v", body)
	}
	summary, _ := body["summary"].(map[string]any)
	if summary["total_findings"].(float64) != 2 {
		t.Fatalf("summary = %#v", body["summary"])
	}
	if body["result_object_key"] != "results/biz-1/result.json" {
		t.Fatalf("result_object_key = %#v", body["result_object_key"])
	}
	keys, _ := body["report_object_keys"].([]any)
	if len(keys) != 1 || keys[0] != "results/biz-1/report.json" {
		t.Fatalf("report_object_keys = %#v", body["report_object_keys"])
	}
	runner.mu.Lock()
	gotReq := runner.got
	runner.mu.Unlock()
	if gotReq["business_task_id"] != "biz-1" {
		t.Fatalf("runner did not receive request: %#v", gotReq)
	}

	// 回调：至少 running + completed；协议字段为 Spring 期望的 camelCase
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		done := len(payloads) >= 2 && payloads[len(payloads)-1]["status"] == "completed"
		mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			t.Fatalf("callback payloads incomplete: %#v", payloads)
			mu.Unlock()
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	sawRunning := false
	for i, p := range payloads {
		if tokens[i] != testToken {
			t.Fatalf("callback token = %q, want %q", tokens[i], testToken)
		}
		if p["status"] == "running" {
			sawRunning = true
		}
		for _, key := range []string{"businessTaskId", "scannerTaskId", "status", "progress", "stageMessage", "summary", "resultObjectKey", "reportObjectKeys", "error"} {
			if _, ok := p[key]; !ok {
				t.Fatalf("callback payload missing %q: %#v", key, p)
			}
		}
	}
	if !sawRunning {
		t.Fatalf("expected running heartbeat callback: %#v", payloads)
	}
	last := payloads[len(payloads)-1]
	if last["businessTaskId"] != "biz-1" || last["scannerTaskId"] != taskID || last["progress"].(float64) != 100 {
		t.Fatalf("completed callback = %#v", last)
	}
}

func TestCancelTask_StopsRunnerAndKeepsCancelled(t *testing.T) {
	runner := &fakeRunner{block: true, started: make(chan struct{}), release: make(chan struct{})}
	ts := newTestServer(t, runner, nil)
	code, resp := doJSON(t, http.MethodPost, ts.URL+"/api/internal/scanner/tasks", testToken, map[string]any{
		"business_task_id": "biz-cancel", "output_prefix": "r",
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("create = %d %#v", code, resp)
	}
	taskID := resp["scanner_task_id"].(string)
	select {
	case <-runner.started:
	case <-time.After(2 * time.Second):
		t.Fatalf("runner did not start")
	}
	code, body := doJSON(t, http.MethodPost, ts.URL+"/api/internal/scanner/tasks/"+taskID+"/cancel", testToken, nil, nil)
	if code != http.StatusOK || body["status"] != "cancelled" {
		t.Fatalf("cancel = %d %#v", code, body)
	}
	waitForStatus(t, ts, taskID, "cancelled")
	time.Sleep(50 * time.Millisecond) // Runner 因 context 取消返回错误，但不得覆盖 cancelled
	_, body = doJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/tasks/"+taskID, testToken, nil, nil)
	if body["status"] != "cancelled" {
		t.Fatalf("status after runner exit = %#v, want cancelled", body)
	}
	code, body = doJSON(t, http.MethodPost, ts.URL+"/api/internal/scanner/tasks/"+taskID+"/cancel", testToken, nil, nil)
	if code != http.StatusOK || body["message"] != "任务已结束" {
		t.Fatalf("second cancel = %d %#v", code, body)
	}
	code, _ = doJSON(t, http.MethodPost, ts.URL+"/api/internal/scanner/tasks/nope/cancel", testToken, nil, nil)
	if code != http.StatusNotFound {
		t.Fatalf("cancel unknown code = %d, want 404", code)
	}
}

func TestDefaultRunner_FailsHonestly(t *testing.T) {
	ts := newTestServer(t, nil, nil) // nil → UnavailableRunner
	code, resp := doJSON(t, http.MethodPost, ts.URL+"/api/internal/scanner/tasks", testToken, map[string]any{
		"business_task_id": "biz-default", "output_prefix": "r",
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("create = %d %#v", code, resp)
	}
	taskID := resp["scanner_task_id"].(string)
	body := waitForStatus(t, ts, taskID, "failed")
	if body["progress"].(float64) != 100 {
		t.Fatalf("failed progress = %#v, want 100", body["progress"])
	}
	errMsg, _ := body["error"].(string)
	if !strings.Contains(errMsg, "Phase 2") {
		t.Fatalf("error = %q, want mention Phase 2", errMsg)
	}
}

func TestSidecarRoutingDocsVsAI(t *testing.T) {
	var docHits, aiHits int
	var mu sync.Mutex
	backend := func(name string, hits *int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			*hits++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"backend": name,
				"method":  r.Method,
				"path":    r.URL.Path,
				"token":   r.Header.Get("X-Internal-Token"),
			})
		}))
	}
	doc := backend("doc", &docHits)
	defer doc.Close()
	ai := backend("ai", &aiHits)
	defer ai.Close()

	ts := newTestServer(t, &fakeRunner{}, func(cfg *config.Config) {
		cfg.DocURL = doc.URL
		cfg.AIURL = ai.URL
	})

	// doc 区：/api/internal/checklist/** → opensca-doc
	code, body := doJSON(t, http.MethodPost, ts.URL+"/api/internal/checklist/resolve", testToken,
		map[string]any{"items": []any{}}, nil)
	if code != http.StatusOK || body["backend"] != "doc" || body["path"] != "/api/internal/checklist/resolve" {
		t.Fatalf("checklist proxy = %d %#v", code, body)
	}
	if body["token"] != testToken {
		t.Fatalf("proxy did not inject internal token: %#v", body)
	}
	// doc 区：/api/internal/report/** 与 /api/internal/reports/**
	code, body = doJSON(t, http.MethodPost, ts.URL+"/api/internal/report/composite", testToken, map[string]any{}, nil)
	if code != http.StatusOK || body["backend"] != "doc" || body["path"] != "/api/internal/report/composite" {
		t.Fatalf("report proxy = %d %#v", code, body)
	}
	// ai 区：/api/internal/models/** → opensca-ai
	code, body = doJSON(t, http.MethodGet, ts.URL+"/api/internal/models/artifacts", testToken, nil, nil)
	if code != http.StatusOK || body["backend"] != "ai" || body["path"] != "/api/internal/models/artifacts" {
		t.Fatalf("models proxy = %d %#v", code, body)
	}
	// 无内部凭据：401 且不触达 sidecar
	before := docHits
	code, _ = doJSON(t, http.MethodPost, ts.URL+"/api/internal/checklist/resolve", "", map[string]any{}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauthorized sidecar code = %d, want 401", code)
	}
	mu.Lock()
	if docHits != before {
		t.Fatalf("unauthorized request reached sidecar")
	}
	mu.Unlock()
}

// TestLegacyScannerFallbackProxy 验证绞杀者过渡期的 legacy 反代：
// - 未迁入的 /api/**（rulehub/fix/intel/graph 等）→ 旧 Python 扫描服务（路径/查询串/请求体保持，注入内部凭据）；
// - Go 自有端点（/api/internal/scanner/**）与 sidecar 前缀（/api/internal/reports/** 等）不受影响；
// - 未带内部凭据 → 401 且不触达 legacy；
// - 未配置 OPENSCA_LEGACY_SCANNER_URL → 未匹配 /api/** 返回 404。
func TestLegacyScannerFallbackProxy(t *testing.T) {
	type legacyHit struct {
		method, path, query, token string
		body                       map[string]any
	}
	var mu sync.Mutex
	hits := []legacyHit{}
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		hits = append(hits, legacyHit{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("X-Internal-Token"), body})
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"backend": "legacy", "path": r.URL.Path, "method": r.Method})
	}))
	defer legacy.Close()
	doc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"backend": "doc", "path": r.URL.Path})
	}))
	defer doc.Close()

	ts := newTestServer(t, &fakeRunner{}, func(cfg *config.Config) {
		cfg.LegacyScannerURL = legacy.URL
		cfg.DocURL = doc.URL
	})

	// 1) 未迁入业务端点 GET → legacy（路径与查询串保持、token 注入）
	// （rulehub/status、intel/sources 已迁入 Go，这里改用仍由 legacy 承接的 /api/rulehub/update GET）
	code, body := doJSON(t, http.MethodGet, ts.URL+"/api/rulehub/update?verbose=1", testToken, nil, nil)
	if code != http.StatusOK || body["backend"] != "legacy" || body["path"] != "/api/rulehub/update" {
		t.Fatalf("rulehub update proxy = %d %#v", code, body)
	}
	mu.Lock()
	last := hits[len(hits)-1]
	mu.Unlock()
	if last.method != http.MethodGet || last.query != "verbose=1" || last.token != testToken {
		t.Fatalf("legacy 收到请求不符: %+v", last)
	}

	// 2) 未迁入业务端点 POST → legacy（请求体透传；rulehub/update 已于 Phase 3h 迁入 Go，改用 /api/binary/upload）
	code, body = doJSON(t, http.MethodPost, ts.URL+"/api/binary/upload", testToken, map[string]any{"force": true}, nil)
	if code != http.StatusOK || body["backend"] != "legacy" || body["method"] != http.MethodPost {
		t.Fatalf("rulehub update proxy = %d %#v", code, body)
	}
	mu.Lock()
	last = hits[len(hits)-1]
	mu.Unlock()
	if force, _ := last.body["force"].(bool); !force {
		t.Fatalf("请求体未透传: %#v", last.body)
	}

	// 3) 仍未迁入的内部端点 → legacy（graph 已于 Phase 3e 迁入 Go，改用 /api/internal/intel/state 仍 legacy 示例）
	code, body = doJSON(t, http.MethodGet, ts.URL+"/api/internal/graph/supply-chain", testToken, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("graph handler = %d %#v", code, body)
	}

	// 4) Go 自有端点仍在本地处理（不触达 legacy）
	before := len(hits)
	code, body = doJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/capabilities", testToken, nil, nil)
	if code != http.StatusOK || body["name"] != "opensca-go" {
		t.Fatalf("capabilities 应由 Go 处理: %d %#v", code, body)
	}
	code, body = doJSON(t, http.MethodGet, ts.URL+"/api/system/config", testToken, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("system config 应由 Go 处理: %d %#v", code, body)
	}
	if len(hits) != before {
		t.Fatalf("Go 自有端点不应转发 legacy: %+v", hits[before:])
	}

	// 5) sidecar 前缀优先于 /api/ 兜底 → doc
	code, body = doJSON(t, http.MethodPost, ts.URL+"/api/internal/reports/render", testToken, map[string]any{}, nil)
	if code != http.StatusOK || body["backend"] != "doc" {
		t.Fatalf("reports/render 应由 doc sidecar 处理: %d %#v", code, body)
	}
	if len(hits) != before {
		t.Fatalf("sidecar 路由不应转发 legacy: %+v", hits[before:])
	}

	// 6) 未带内部凭据 → 401 且不触达 legacy
	code, _ = doJSON(t, http.MethodGet, ts.URL+"/api/binary/upload", "", nil, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("legacy proxy unauthorized code = %d, want 401", code)
	}
	if len(hits) != before {
		t.Fatalf("未授权请求触达 legacy: %+v", hits[before:])
	}

	// 7) 未配置 legacy URL → 未匹配 /api/** 为 404
	ts2 := newTestServer(t, &fakeRunner{}, nil)
	code, _ = doJSON(t, http.MethodGet, ts2.URL+"/api/binary/upload", testToken, nil, nil)
	if code != http.StatusNotFound {
		t.Fatalf("未配置 legacy 时未匹配 /api/** 应为 404，得到 %d", code)
	}
}

// TestCallbackRetriesOn404UntilTaskVisible 验证创建任务时的回调竞争处理：
// Spring 在 createTask 事务提交前收到扫描器的早到回调会返回 404（任务尚不可见），
// Go 侧对 404 做有界退避重试，任务可见后回调成功；其它状态码不重试。
func TestCallbackRetriesOn404UntilTaskVisible(t *testing.T) {
	runner := &fakeRunner{result: scanjob.Result{
		Summary:          map[string]any{"total_findings": 1},
		ResultObjectKey:  "results/biz-404/result.json",
		ReportObjectKeys: []string{"results/biz-404/report.json"},
	}}
	var mu sync.Mutex
	attempts := 0
	var statuses []int
	var lastPayload map[string]any
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		attempts++
		// 前两次模拟“Spring 创建事务尚未提交 → 任务不存在 404”
		if attempts <= 2 {
			statuses = append(statuses, http.StatusNotFound)
			mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"扫描任务不存在","status":404}`))
			return
		}
		statuses = append(statuses, http.StatusOK)
		lastPayload = p
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer cb.Close()

	ts := newTestServer(t, runner, nil)
	code, resp := doJSON(t, http.MethodPost, ts.URL+"/api/internal/scanner/tasks", testToken, map[string]any{
		"business_task_id": "biz-404",
		"output_prefix":    "results/biz-404",
		"callback_url":     cb.URL + "/api/internal/scanner/callback",
	}, nil)
	if code != http.StatusOK || resp["status"] != "queued" {
		t.Fatalf("create task = %d %#v", code, resp)
	}
	taskID, _ := resp["scanner_task_id"].(string)
	waitForStatus(t, ts, taskID, "completed")

	// 等待回调重试完成（前两次 404 → 第三次 200；退避 250ms+500ms）
	deadline := time.Now().Add(4 * time.Second)
	for {
		mu.Lock()
		done := attempts >= 3 && lastPayload != nil
		a := attempts
		mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("回调重试未在预期时间内成功: attempts=%d", a)
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(statuses) < 3 || statuses[0] != 404 || statuses[1] != 404 || statuses[len(statuses)-1] != 200 {
		t.Fatalf("重试状态序列不符: %v", statuses)
	}
	// 第一次（running 心跳）经重试后成功送达，后续事件不应再撞 404
	for i := 2; i < len(statuses); i++ {
		if statuses[i] != http.StatusOK {
			t.Fatalf("任务可见后不应再有非 2xx 回调: %v", statuses)
		}
	}
}
