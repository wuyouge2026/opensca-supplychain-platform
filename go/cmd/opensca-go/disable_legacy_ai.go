package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"opensca/go/internal/configstore"
)

// runDisableLegacyAI 实现 `opensca-go disable-legacy-ai`：清理旧 Python 存储
// （scan_results.json）中仍为 true 的 ai_enabled/llm_enabled 与 llm_api_key，
// 避免 legacy api/worker 绕过 Go 配置的“全局关闭 AI”决策。
func runDisableLegacyAI(args []string) int {
	fs := flag.NewFlagSet("disable-legacy-ai", flag.ContinueOnError)
	path := fs.String("scan-results", "/app/data/scan_results.json", "旧 Python scan_results.json 路径")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	changed, err := configstore.DisableLegacyAI(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "disable-legacy-ai 失败: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(map[string]any{"path": *path, "changed": changed}, "", "  ")
	fmt.Println(string(raw))
	return 0
}
