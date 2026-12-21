package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"opensca/go/internal/config"
)

func doRawJSON(t *testing.T, method, url, token string, body any) (int, any) {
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
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode %s %s: %v (body=%s)", method, url, err, string(raw))
	}
	return resp.StatusCode, out
}

func TestComplianceRoutesMigrated(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)

	code, body := doRawJSON(t, http.MethodGet, ts.URL+"/api/compliance/baselines", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("baselines status=%d body=%v", code, body)
	}
	list, ok := body.([]any)
	if !ok || len(list) == 0 {
		t.Fatalf("baselines 应为非空数组: %#v", body)
	}
	ids := map[string]bool{}
	for _, item := range list {
		m, _ := item.(map[string]any)
		ids[m["id"].(string)] = true
		if m["name"] == nil || m["description"] == nil {
			t.Errorf("baseline 缺少 name/description: %v", m)
		}
	}
	if !ids["dengbao_general"] || !ids["dbll_v2"] {
		t.Errorf("基线列表缺少预期 id: %v", ids)
	}

	code, body = doRawJSON(t, http.MethodGet, ts.URL+"/api/compliance/controls", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("controls status=%d body=%v", code, body)
	}
	controls, ok := body.([]any)
	if !ok || len(controls) == 0 {
		t.Fatalf("controls 应为非空数组: %#v", body)
	}
	first, _ := controls[0].(map[string]any)
	if first["status"] != "未覆盖" || first["severity"] == nil || first["evaluation_items"] == nil {
		t.Errorf("controls 条目字段不符: %v", first)
	}
	// 历史别名 dbll → dbll_v2
	code, canonical := doRawJSON(t, http.MethodGet, ts.URL+"/api/compliance/controls?baseline=dbll_v2", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("controls dbll_v2 status=%d body=%v", code, canonical)
	}
	code, aliased := doRawJSON(t, http.MethodGet, ts.URL+"/api/compliance/controls?baseline=dbll", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("controls alias status=%d body=%v", code, aliased)
	}
	if fmt.Sprint(aliased) != fmt.Sprint(canonical) {
		t.Errorf("别名 dbll 应与 dbll_v2 返回一致")
	}
	code, errBody := doRawJSON(t, http.MethodGet, ts.URL+"/api/compliance/controls?baseline=nope", testToken, nil)
	if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(errBody), "未知的合规基线") {
		t.Errorf("未知基线应 400: %d %v", code, errBody)
	}

	// check-findings：结果统计与整体状态
	payload := map[string]any{
		"findings": []any{
			map[string]any{"rule_id": "LICENSE_CHECK_001", "severity": "high", "extra_data": map[string]any{"source": "license"}},
			map[string]any{"rule_id": "CVE-2024-0001", "severity": "low", "extra_data": map[string]any{"source": "trivy"}},
		},
		"baseline":     "dengbao_general",
		"project_name": "proj-x",
		"scan_id":      "scan-1",
	}
	code, respAny := doRawJSON(t, http.MethodPost, ts.URL+"/api/compliance/check-findings", testToken, payload)
	if code != http.StatusOK {
		t.Fatalf("check-findings status=%d body=%v", code, respAny)
	}
	resp, _ := respAny.(map[string]any)
	if resp["project_name"] != "proj-x" || resp["scan_id"] != "scan-1" {
		t.Errorf("project_name/scan_id 未回显: %v", resp)
	}
	total := int(resp["total_count"].(float64))
	if total == 0 {
		t.Errorf("total_count 应 > 0: %v", resp)
	}
	sum := int(resp["compliant_count"].(float64)) + int(resp["partial_count"].(float64)) +
		int(resp["non_compliant_count"].(float64)) + int(resp["uncovered_count"].(float64))
	if sum != total {
		t.Errorf("各状态计数之和应等于 total_count: %d vs %d", sum, total)
	}
	if resp["overall_status"] == "" || resp["controls"] == nil {
		t.Errorf("响应缺少 controls/overall_status: %v", resp)
	}

	// 未知基线 400
	code, _ = doRawJSON(t, http.MethodPost, ts.URL+"/api/compliance/check-findings", testToken,
		map[string]any{"findings": []any{}, "baseline": "unknown-baseline"})
	if code != http.StatusBadRequest {
		t.Errorf("未知基线 check-findings 应 400: %d", code)
	}

	// 超过 10000 条 400
	many := make([]any, maxComplianceFindings+1)
	for i := range many {
		many[i] = map[string]any{"rule_id": "X"}
	}
	code, body = doRawJSON(t, http.MethodPost, ts.URL+"/api/compliance/check-findings", testToken,
		map[string]any{"findings": many})
	if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(body), "超过上限") {
		t.Errorf("超限 findings 应 400: %d %v", code, body)
	}
}

func TestComplianceCheckFindings_AcceptsLargeBody(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)
	big := strings.Repeat("x", 9<<20)
	code, body := doRawJSON(t, http.MethodPost, ts.URL+"/api/compliance/check-findings", testToken, map[string]any{
		"findings": []any{map[string]any{"rule_id": "LICENSE_CHECK_001", "severity": "high", "description": big, "extra_data": map[string]any{"source": "license"}}},
		"baseline": "dengbao_general",
	})
	if code != http.StatusOK {
		t.Fatalf("超过 8MB 的合规请求应被接受（64MB 上限）: code=%d body=%v", code, fmt.Sprint(body)[:minIntTest(300, len(fmt.Sprint(body)))])
	}
}

func minIntTest(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestSPDXIDsRouteMigrated(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)
	listPath := filepath.Join(t.TempDir(), "spdx-license-list.json")
	content := `{"licenseListVersion":"3.25","generatedFrom":"test","licenses":[{"id":"MIT","name":"MIT License","deprecated":false},{"id":"GPL-3.0","name":"GPL v3","deprecated":true},{"id":"Apache-2.0","name":"Apache License 2.0","deprecated":false}]}`
	if err := os.WriteFile(listPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENSCA_SPDX_LIST", listPath)

	code, bodyAny := doRawJSON(t, http.MethodGet, ts.URL+"/api/license/spdx-ids", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("spdx-ids status=%d body=%v", code, bodyAny)
	}
	body := bodyAny.(map[string]any)
	if body["available"] != true || int(body["total"].(float64)) != 3 || int(body["count"].(float64)) != 3 {
		t.Errorf("spdx 全量响应不符: %v", body)
	}
	if body["licenseListVersion"] != "3.25" || body["generatedFrom"] != "test" {
		t.Errorf("版本元数据不符: %v", body)
	}
	// 过滤 + 不包含 deprecated + limit
	code, bodyAny = doRawJSON(t, http.MethodGet, ts.URL+"/api/license/spdx-ids?query=license&include_deprecated=false&limit=1", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("spdx filtered status=%d", code)
	}
	body = bodyAny.(map[string]any)
	if int(body["count"].(float64)) != 1 || int(body["total"].(float64)) != 3 {
		t.Errorf("过滤/limit 响应不符: %v", body)
	}
	items := body["licenses"].([]any)
	first := items[0].(map[string]any)
	if first["id"] != "MIT" || first["deprecated"] != false {
		t.Errorf("过滤结果不符: %v", first)
	}
	code, _ = doRawJSON(t, http.MethodGet, ts.URL+"/api/license/spdx-ids?limit=5000", testToken, nil)
	if code != http.StatusBadRequest {
		t.Errorf("limit 超界应 400: %d", code)
	}
	// 清单缺失 → available=false + notice
	t.Setenv("OPENSCA_SPDX_LIST", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("OPENSCA_RULES_DIR", filepath.Join(t.TempDir(), "no-rules"))
	t.Setenv("OPENSCA_LIBPACK_ROOT", filepath.Join(t.TempDir(), "no-libpack"))
	code, bodyAny = doRawJSON(t, http.MethodGet, ts.URL+"/api/license/spdx-ids", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("missing spdx status=%d", code)
	}
	body = bodyAny.(map[string]any)
	if body["available"] != false || !strings.Contains(fmt.Sprint(body["notice"]), "SPDX") {
		t.Errorf("缺失清单应返回 available=false + notice: %v", body)
	}
}

func TestIntelStateRouteMigrated(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)
	dir := t.TempDir()
	t.Setenv("OPENSCA_INTEL_STATE_DIR", dir)
	t.Setenv("OPENSCA_INTEL_KNOWN_IDS_LIMIT", "2000")
	ids := make([]string, 105)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2024-%04d", i)
	}
	raw, _ := json.Marshal(map[string]any{"last_collect_time": "2026-12-21T04:00:07+00:00", "last_vuln_ids": ids})
	if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, bodyAny := doRawJSON(t, http.MethodGet, ts.URL+"/api/intel/state", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("intel/state status=%d body=%v", code, bodyAny)
	}
	body := bodyAny.(map[string]any)
	if int(body["known_ids_count"].(float64)) != 105 || int(body["known_ids_limit"].(float64)) != 2000 {
		t.Errorf("intel state 计数/上限不符: %v", body)
	}
	if body["last_collect_time"] != "2026-12-21T04:00:07+00:00" {
		t.Errorf("last_collect_time 不符: %v", body["last_collect_time"])
	}
	preview := body["last_vuln_ids"].([]any)
	if len(preview) != 100 || preview[len(preview)-1] != "CVE-2024-0104" {
		t.Errorf("last_vuln_ids 预览应为最后 100 条: len=%d last=%v", len(preview), preview[len(preview)-1])
	}

	// 无状态文件 → 空状态且 limit 低值收敛到 1000
	t.Setenv("OPENSCA_INTEL_STATE_DIR", t.TempDir())
	t.Setenv("OPENSCA_INTEL_KNOWN_IDS_LIMIT", "10")
	code, bodyAny = doRawJSON(t, http.MethodGet, ts.URL+"/api/intel/state", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("intel/state empty status=%d", code)
	}
	body = bodyAny.(map[string]any)
	if body["last_collect_time"] != nil || int(body["known_ids_count"].(float64)) != 0 || int(body["known_ids_limit"].(float64)) != 1000 {
		t.Errorf("空 intel state 不符: %v", body)
	}
	if len(body["last_vuln_ids"].([]any)) != 0 {
		t.Errorf("空状态预览应为空: %v", body["last_vuln_ids"])
	}
}

func TestRulehubStatusRouteMigrated(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)
	var gotAuth, gotPath string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{"channels":[{"name":"platform","kind":"libpack","latest_version":"v2"},{"name":"other","kind":"x","latest_version":"v1"}]}`))
	}))
	defer hub.Close()

	dataDir := t.TempDir()
	libpackRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(libpackRoot, ".rulehub"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(libpackRoot, ".rulehub", "state.json"), []byte(`{"platform":{"version":"v2","applied_at":"2026-12-21 10:00:00","kind":"libpack"}}`), 0o644)
	if err := os.MkdirAll(filepath.Join(dataDir, "rulehub"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dataDir, "rulehub", "last-update.json"), []byte(`{"status":"done","started_at":"2026-12-21 09:00:00","stdout":"big-log"}`), 0o644)
	t.Setenv("DATA_DIR", dataDir)
	t.Setenv("OPENSCA_RULEHUB_ENABLED", "true")
	t.Setenv("OPENSCA_RULEHUB_URL", hub.URL)
	t.Setenv("OPENSCA_RULEHUB_TOKEN", "rt-token")
	t.Setenv("OPENSCA_LIBPACK_ROOT", libpackRoot)

	code, bodyAny := doRawJSON(t, http.MethodGet, ts.URL+"/api/rulehub/status", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("rulehub status=%d body=%v", code, bodyAny)
	}
	body := bodyAny.(map[string]any)
	if gotAuth != "Bearer rt-token" || gotPath != "/api/v1/channels" {
		t.Errorf("RuleHub 请求不符: auth=%q path=%q", gotAuth, gotPath)
	}
	if body["enabled"] != true || body["hubReachable"] != true || body["takeoverSchedule"] != true || body["error"] != "" {
		t.Errorf("rulehub status 基础字段不符: %v", body)
	}
	channels := body["channels"].([]any)
	if len(channels) != 2 {
		t.Fatalf("channels 数量不符: %v", channels)
	}
	p := channels[0].(map[string]any)
	if p["name"] != "platform" || p["hubVersion"] != "v2" || p["localVersion"] != "v2" || p["localAppliedAt"] != "2026-12-21 10:00:00" || p["upToDate"] != true {
		t.Errorf("平台通道 state 不符: %v", p)
	}
	o := channels[1].(map[string]any)
	if o["upToDate"] != false {
		t.Errorf("未应用通道 upToDate 应为 false: %v", o)
	}
	updateState := body["updateState"].(map[string]any)
	if updateState["status"] != "done" || updateState["stdout"] != nil {
		t.Errorf("updateState 应移除 stdout 且保留状态: %v", updateState)
	}
	if body["lastUpdate"] == nil {
		t.Errorf("lastUpdate 应为本地状态文件内容")
	}

	// 未配置 RuleHub → 200 + error 说明，仍返回本地状态
	t.Setenv("OPENSCA_RULEHUB_URL", "")
	t.Setenv("OPENSCA_RULEHUB_TOKEN", "")
	code, bodyAny = doRawJSON(t, http.MethodGet, ts.URL+"/api/rulehub/status", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("rulehub unconfigured status=%d", code)
	}
	body = bodyAny.(map[string]any)
	if body["hubReachable"] != false || !strings.Contains(fmt.Sprint(body["error"]), "未配置 OPENSCA_RULEHUB_URL") {
		t.Errorf("未配置 RuleHub 返回不符: %v", body)
	}
	if body["updateState"] == nil || body["lastUpdate"] == nil {
		t.Errorf("未配置时仍应返回本地状态: %v", body)
	}
}

func TestIntelSourcesMigratedAndLegacyAIDisabled(t *testing.T) {
	legacyHits := 0
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		legacyHits++
		_, _ = w.Write([]byte(`{"backend":"legacy"}`))
	}))
	defer legacy.Close()
	ts := newTestServer(t, &fakeRunner{}, func(c *config.Config) { c.LegacyScannerURL = legacy.URL })

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		code, bodyAny := doRawJSON(t, method, ts.URL+"/api/intel/sources", testToken, nil)
		if code != http.StatusOK {
			t.Fatalf("intel/sources %s status=%d body=%v", method, code, bodyAny)
		}
		sources := bodyAny.(map[string]any)["sources"].([]any)
		if len(sources) != 7 {
			t.Fatalf("sources 数量 = %d, want 7", len(sources))
		}
		first := sources[0].(map[string]any)
		if first["id"] != "nvd" || first["enabled"] != true || first["role"] != "collect" {
			t.Errorf("nvd source 字段不符: %v", first)
		}
	}
	code, bodyAny := doRawJSON(t, http.MethodGet, ts.URL+"/api/ai/findings/1/suggestion", testToken, nil)
	if code != http.StatusForbidden || !strings.Contains(fmt.Sprint(bodyAny), "legacy AI 路由已禁用") {
		t.Errorf("legacy /api/ai/* 应被禁用: %d %v", code, bodyAny)
	}
	if legacyHits != 0 {
		t.Errorf("legacy AI 路径不应转发旧 api: hits=%d", legacyHits)
	}
}

func TestSupplyChainGraphMigrated(t *testing.T) {
	ts := newTestServer(t, &fakeRunner{}, nil)
	payload := map[string]any{
		"components": []any{
			map[string]any{"name": "app", "version": "1.0.0", "dependsOn": []any{"lib@2.0.0"}},
			map[string]any{"name": "lib", "version": "2.0.0"},
		},
		"findings": []any{map[string]any{"component": "lib@2.0.0", "severity": "critical"}},
	}
	code, bodyAny := doRawJSON(t, http.MethodPost, ts.URL+"/api/internal/graph/supply-chain", testToken, payload)
	if code != http.StatusOK {
		t.Fatalf("graph status=%d body=%v", code, bodyAny)
	}
	body := bodyAny.(map[string]any)
	nodes := body["nodes"].([]any)
	edges := body["edges"].([]any)
	if len(nodes) != 2 || len(edges) != 1 {
		t.Fatalf("graph nodes/edges = %d/%d", len(nodes), len(edges))
	}
	path := body["criticalPath"].([]any)
	if len(path) != 2 || path[0] != "app@1.0.0" || path[1] != "lib@2.0.0" {
		t.Errorf("criticalPath = %v", path)
	}
	stats := body["stats"].(map[string]any)
	if int(stats["nodes"].(float64)) != 2 || int(stats["edges"].(float64)) != 1 || int(stats["cycles"].(float64)) != 0 {
		t.Errorf("stats = %v", stats)
	}
	summary := body["summary"].(map[string]any)
	top := summary["topNodes"].([]any)
	if len(top) != 1 {
		t.Fatalf("topNodes = %v", top)
	}
	first := top[0].(map[string]any)
	if first["id"] != "lib@2.0.0" || first["score"].(float64) != 40 || first["maxSeverity"] != "critical" {
		t.Errorf("topNode = %v", first)
	}
}

func TestLegacyUsageTracking(t *testing.T) {
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer legacy.Close()
	ts := newTestServer(t, &fakeRunner{}, func(c *config.Config) { c.LegacyScannerURL = legacy.URL })
	for i := 0; i < 2; i++ {
		code, _ := doJSON(t, http.MethodPost, ts.URL+"/api/binary/upload", testToken, map[string]any{}, nil)
		if code != http.StatusOK {
			t.Fatalf("legacy binary status=%d", code)
		}
	}
	code, bodyAny := doRawJSON(t, http.MethodGet, ts.URL+"/api/internal/scanner/legacy-usage", testToken, nil)
	if code != http.StatusOK {
		t.Fatalf("legacy-usage status=%d body=%v", code, bodyAny)
	}
	usage := bodyAny.(map[string]any)["usage"].([]any)
	if len(usage) != 1 {
		t.Fatalf("usage = %v", usage)
	}
	first := usage[0].(map[string]any)
	if first["method"] != "POST" || first["path"] != "/api/binary/upload" || int(first["count"].(float64)) != 2 {
		t.Errorf("usage entry = %v", first)
	}
}
