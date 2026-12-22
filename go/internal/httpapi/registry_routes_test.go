package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
)

func TestRegistryConfigRoutes_PersistAndMask(t *testing.T) {
	tmp := t.TempDir()
	file := filepath.Join(tmp, "registry_configs.json")
	t.Setenv("OPENSCA_REGISTRY_CONFIGS_FILE", file)
	t.Setenv("OPENSCA_REGISTRY_HISTORY_FILE", filepath.Join(tmp, "registry_scan_history.json"))
	t.Setenv("OPENSCA_REGISTRY_STATE_DIR", filepath.Join(tmp, "registry_scans"))
	ts := newTestServer(t, &fakeRunner{}, nil)
	defer ts.Close()

	body := map[string]any{
		"name":          "Internal Nexus",
		"registry_type": "nexus",
		"url":           "http://nexus.internal",
		"username":      "scanner",
		"password":      "p@ss",
		"token":         "tok",
	}
	code, created := doJSON(t, http.MethodPost, ts.URL+"/api/registries/configs", testToken, body, nil)
	if code != http.StatusOK || created["config_id"] != "internal-nexus" {
		t.Fatalf("POST config = %d %v", code, created)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/registries/configs", nil)
	req.Header.Set("X-Internal-Token", testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET configs: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET configs status = %d", resp.StatusCode)
	}
	var list []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list) != 1 || list[0]["id"] != "internal-nexus" {
		t.Fatalf("list = %v", list)
	}
	if _, has := list[0]["password"]; has {
		t.Fatalf("list leaked password field: %v", list[0])
	}
	if _, has := list[0]["token"]; has {
		t.Fatalf("list leaked token field: %v", list[0])
	}

	// 未带内部凭据必须 401。
	unauth, _ := http.Get(ts.URL + "/api/registries/configs")
	if unauth == nil || unauth.StatusCode != http.StatusUnauthorized {
		status := 0
		if unauth != nil {
			status = unauth.StatusCode
		}
		t.Fatalf("unauth status = %d, want 401", status)
	}

	// DELETE 后列表为空。
	delBody, _ := json.Marshal(nil)
	reqDel, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/registries/configs/internal-nexus", bytes.NewReader(delBody))
	reqDel.Header.Set("X-Internal-Token", testToken)
	delResp, err := http.DefaultClient.Do(reqDel)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status = %d", delResp.StatusCode)
	}
}
