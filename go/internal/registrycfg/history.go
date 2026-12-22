package registrycfg

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// DataDir 返回共享数据目录（与 Python DATA_DIR 对齐）。
func DataDir() string {
	if dir := strings.TrimSpace(os.Getenv("DATA_DIR")); dir != "" {
		return dir
	}
	return "/app/data"
}

// HistoryPath 返回私有仓库扫描历史文件路径（Python bridge 写入、Go 读取）。
func HistoryPath() string {
	if p := strings.TrimSpace(os.Getenv("OPENSCA_REGISTRY_HISTORY_FILE")); p != "" {
		return p
	}
	return filepath.Join(DataDir(), "registry_scan_history.json")
}

// ReadHistory 读取指定配置的扫描历史；文件不存在返回空列表。
func ReadHistory(configID string) ([]map[string]any, error) {
	raw, err := os.ReadFile(HistoryPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []map[string]any{}, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return []map[string]any{}, nil
	}
	var payload struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(payload.Entries))
	for _, e := range payload.Entries {
		if id, _ := e["config_id"].(string); id == configID {
			out = append(out, e)
		}
	}
	return out, nil
}

// StatePath 返回 Python private_registry 保存的单仓库扫描状态文件路径。
func StatePath(configID string) string {
	if dir := strings.TrimSpace(os.Getenv("OPENSCA_REGISTRY_STATE_DIR")); dir != "" {
		return filepath.Join(dir, configID+".json")
	}
	return filepath.Join(DataDir(), "registry_scans", configID+".json")
}
