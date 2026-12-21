package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"opensca/go/internal/config"
	"opensca/go/internal/scan"
)

// runRefreshActivity 实现 `opensca-go refresh-activity`：抓取种子仓库维护活跃度指标，
// 生成 rules_dir/activity-snapshot.json（替代旧 Celery libpack_refresh 的 activity 段）。
// 退出码：0 成功；1 抓取/写入失败；2 参数错误。
func runRefreshActivity(args []string) int {
	fs := flag.NewFlagSet("refresh-activity", flag.ContinueOnError)
	cfg := config.Load()
	rulesDir := strings.TrimSpace(os.Getenv("OPENSCA_RULES_DIR"))
	if rulesDir == "" {
		rulesDir = strings.TrimSpace(cfg.RulesDir)
	}
	if rulesDir == "" {
		rulesDir = "/app/data/libpack/platform"
	}
	out := fs.String("out", filepath.Join(rulesDir, "activity-snapshot.json"), "输出 activity-snapshot.json 路径")
	maxRepos := fs.Int("max-repos", 200, "最多抓取的种子仓库数")
	timeout := fs.Duration("timeout", 10*time.Minute, "整体超时")
	token := fs.String("token", os.Getenv("GITHUB_TOKEN"), "GitHub Token（匿名配额 60 次/小时，推荐配置）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	count, dataDate, err := scan.RefreshActivitySnapshot(ctx, *out, *token, *maxRepos, nil, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "refresh-activity 失败: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(map[string]any{
		"path": *out, "repos": count, "dataDate": dataDate,
	}, "", "  ")
	fmt.Println(string(raw))
	return 0
}
