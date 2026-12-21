package configstore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// DisableLegacyAI 把旧 Python 存储（scan_results.json）中的 system_config 清理为“AI/LLM 关闭”：
//   - ai_enabled = false、llm_enabled = false；
//   - 清空 llm_api_key（旧存储已非权威配置源，凭据保留在 Go system_config.json）；
//   - 原子写回并把文件权限收紧为 0600。
//
// 为什么需要：切流后 Go configstore 是单一事实源，但旧 api/worker 仍读取
// scan_results.json 里的 system_config；若那里还是 ai_enabled/llm_enabled=true，
// 任何仍走 legacy 的 AI 路由或回滚都可能绕过“全局关闭 AI”决策。
func DisableLegacyAI(scanResultsPath string) (changed bool, err error) {
	if scanResultsPath == "" {
		return false, fmt.Errorf("scan_results 路径不能为空")
	}
	raw, err := os.ReadFile(scanResultsPath)
	if err != nil {
		return false, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, fmt.Errorf("解析 scan_results.json 失败: %w", err)
	}
	configs, _ := doc["_configs"].(map[string]any)
	if configs == nil {
		configs = map[string]any{}
		doc["_configs"] = configs
	}
	entry, _ := configs["system_config"].(map[string]any)
	if entry == nil {
		entry = map[string]any{}
		configs["system_config"] = entry
	}
	value, _ := entry["value"].(map[string]any)
	if value == nil {
		value = map[string]any{}
		entry["value"] = value
	}
	if v, ok := value["ai_enabled"].(bool); !ok || v {
		value["ai_enabled"] = false
		changed = true
	}
	if v, ok := value["llm_enabled"].(bool); !ok || v {
		value["llm_enabled"] = false
		changed = true
	}
	if key, ok := value["llm_api_key"].(string); ok && key != "" {
		value["llm_api_key"] = ""
		changed = true
	}
	if !changed {
		_ = os.Chmod(scanResultsPath, 0o600)
		return false, nil
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	out = append(out, '\n')
	if err := os.MkdirAll(filepath.Dir(scanResultsPath), 0o755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(scanResultsPath), "scan_results.*.tmp")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	_ = os.Chmod(tmpName, 0o600)
	if err := os.Rename(tmpName, scanResultsPath); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	_ = os.Chmod(scanResultsPath, 0o600)
	return true, nil
}
