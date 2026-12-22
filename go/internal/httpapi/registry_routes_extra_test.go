package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegistryConnectionHistoryStateAndScanGuards(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("OPENSCA_REGISTRY_CONFIGS_FILE", tmp+"/registry_configs.json")
	t.Setenv("OPENSCA_REGISTRY_HISTORY_FILE", tmp+"/registry_scan_history.json")
	t.Setenv("OPENSCA_REGISTRY_STATE_DIR", tmp+"/registry_scans")
	ts := newTestServer(t, &fakeRunner{}, nil)
	defer ts.Close()

	// 本地假 Nexus：/service/rest/v1/status -> 200。
	fakeNexus := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/rest/v1/status" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer fakeNexus.Close()

	code, body := doJSON(t, http.MethodPost, ts.URL+"/api/registries/test-connection", testToken, map[string]any{
		"registry_type": "nexus",
		"url":           fakeNexus.URL,
	}, nil)
	if code != http.StatusOK || body["status"] != "ok" || body["http_status"] != float64(200) {
		t.Fatalf("test-connection = %d %v", code, body)
	}

	// 非法 registry_type -> 400。
	code, _ = doJSON(t, http.MethodPost, ts.URL+"/api/registries/test-connection", testToken, map[string]any{
		"registry_type": "gitlab",
		"url":           fakeNexus.URL,
	}, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid type status = %d, want 400", code)
	}

	// 禁用配置手动扫描 -> 400；历史/状态为空。
	enabledFalse := false
	code, created := doJSON(t, http.MethodPost, ts.URL+"/api/registries/configs", testToken, map[string]any{
		"name": "Disabled Repo", "registry_type": "nexus", "url": fakeNexus.URL, "enabled": enabledFalse,
	}, nil)
	if code != http.StatusOK || created["config_id"] != "disabled-repo" {
		t.Fatalf("create config = %d %v", code, created)
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/registries/disabled-repo/scan", nil)
	req.Header.Set("X-Internal-Token", testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("scan disabled: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("scan disabled status = %d, want 400", resp.StatusCode)
	}

	for _, path := range []string{"/api/registries/disabled-repo/history", "/api/registries/disabled-repo/state"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("X-Internal-Token", testToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("GET %s status = %d", path, resp.StatusCode)
		}
		var payload any
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			resp.Body.Close()
			t.Fatalf("decode %s: %v", path, err)
		}
		resp.Body.Close()
		if path == "/api/registries/disabled-repo/history" {
			if list, ok := payload.([]any); !ok || len(list) != 0 {
				t.Fatalf("history = %#v, want empty list", payload)
			}
		} else if m, ok := payload.(map[string]any); !ok || m["config_id"] != "disabled-repo" || m["total_scanned"] != float64(0) {
			t.Fatalf("state = %#v", payload)
		}
	}

	// 不存在配置手动扫描 -> 404。
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/registries/no-such/scan", nil)
	req.Header.Set("X-Internal-Token", testToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("scan missing: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("scan missing status = %d, want 404", resp.StatusCode)
	}
}
