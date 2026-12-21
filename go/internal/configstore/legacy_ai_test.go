package configstore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDisableLegacyAI_ClearsFlagsAndKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan_results.json")
	raw := map[string]any{
		"_configs": map[string]any{
			"system_config": map[string]any{
				"value": map[string]any{
					"ai_enabled":  true,
					"llm_enabled": true,
					"llm_api_key": "sk-secret",
					"llm_model":   "keep-model",
				},
			},
		},
		"other": map[string]any{"keep": true},
	}
	encoded, _ := json.Marshal(raw)
	if err := os.WriteFile(path, encoded, 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := DisableLegacyAI(path)
	if err != nil || !changed {
		t.Fatalf("DisableLegacyAI: changed=%v err=%v", changed, err)
	}
	savedRaw, _ := os.ReadFile(path)
	var saved map[string]any
	_ = json.Unmarshal(savedRaw, &saved)
	value := saved["_configs"].(map[string]any)["system_config"].(map[string]any)["value"].(map[string]any)
	if value["ai_enabled"] != false || value["llm_enabled"] != false || value["llm_api_key"] != "" {
		t.Errorf("AI 开关/密钥未清理: %v", value)
	}
	if value["llm_model"] != "keep-model" || saved["other"] == nil {
		t.Errorf("其它配置不应被改动: %v", saved)
	}
	if info, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("文件权限应为 0600，实际 %o", info.Mode().Perm())
	}
	// 幂等：再次执行不应改动
	changed, err = DisableLegacyAI(path)
	if err != nil || changed {
		t.Errorf("第二次调用应无变化: changed=%v err=%v", changed, err)
	}
}
