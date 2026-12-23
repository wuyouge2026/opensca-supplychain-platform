package configstore

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// ImportResult 是系统配置导入的结果摘要。
type ImportResult struct {
	Path       string `json:"path"`
	Keys       int    `json:"keys"`
	DisabledAI bool   `json:"disabled_ai"`
}

// ImportFromURL 从旧 Python 扫描服务的内部端点 GET /api/internal/system/config 读取系统配置，
// 可选强制关闭 AI/LLM（切流前决策：关闭全局 AI），并原子写入 Go 的配置 JSON 文件。
//
// baseURL 为旧扫描服务根地址（如 http://api:8000，不带 /api）。
func ImportFromURL(ctx context.Context, client *http.Client, baseURL, token, outPath string, disableAI bool) (ImportResult, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ImportResult{}, fmt.Errorf("legacy 扫描服务地址不能为空")
	}
	if outPath == "" {
		return ImportResult{}, fmt.Errorf("输出配置路径不能为空")
	}
	if client == nil {
		client = http.DefaultClient
	}
	url := base + "/api/internal/system/config"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ImportResult{}, fmt.Errorf("构造配置读取请求失败: %w", err)
	}
	if token != "" {
		req.Header.Set("X-Internal-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ImportResult{}, fmt.Errorf("读取旧扫描服务配置失败（%s）: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return ImportResult{}, fmt.Errorf("读取配置响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		detail := strings.TrimSpace(string(body))
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return ImportResult{}, fmt.Errorf("旧扫描服务返回 %d: %s", resp.StatusCode, detail)
	}
	var config map[string]any
	if err := json.Unmarshal(body, &config); err != nil {
		return ImportResult{}, fmt.Errorf("旧扫描服务配置响应不是合法 JSON 对象: %w", err)
	}
	if config == nil {
		return ImportResult{}, fmt.Errorf("旧扫描服务配置响应为空")
	}
	if disableAI {
		config["ai_enabled"] = false
		config["llm_enabled"] = false
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return ImportResult{}, fmt.Errorf("序列化配置失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return ImportResult{}, fmt.Errorf("创建配置目录失败: %w", err)
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return ImportResult{}, fmt.Errorf("写入配置临时文件失败: %w", err)
	}
	if err := os.Rename(tmp, outPath); err != nil {
		_ = os.Remove(tmp)
		return ImportResult{}, fmt.Errorf("替换配置文件失败: %w", err)
	}
	_ = os.Chmod(outPath, 0o600)
	return ImportResult{Path: outPath, Keys: len(config), DisabledAI: disableAI}, nil
}
