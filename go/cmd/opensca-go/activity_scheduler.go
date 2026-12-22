package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"opensca/go/internal/config"
	"opensca/go/internal/leader"
	"opensca/go/internal/scan"
)

// startActivityRefresher 是 Go 内置的 activity-snapshot.json 定时供给任务：
// 启动时若快照缺失/过期先刷新一次，之后每 OPENSCA_GO_ACTIVITY_REFRESH_INTERVAL 刷新。
// GITHUB_TOKEN 为空时匿名配额有限（60/h），失败只记日志不影响服务；建议部署方配置 token。
// 未配置 token 时自动把单次抓取仓库数限制在 anonymousActivityMaxRepos，避免匿名配额一次性耗尽。
const anonymousActivityMaxRepos = 10

func effectiveActivityMaxRepos(token string, configured int) int {
	if configured <= 0 {
		configured = 200
	}
	if strings.TrimSpace(token) == "" && configured > anonymousActivityMaxRepos {
		return anonymousActivityMaxRepos
	}
	return configured
}

func startActivityRefresher(ctx context.Context, cfg config.Config, lease *leader.Lease) {
	interval := cfg.ActivityRefreshInterval
	if interval <= 0 {
		return
	}
	outPath := strings.TrimSpace(cfg.ActivitySnapshotPath)
	if outPath == "" {
		rulesDir := strings.TrimSpace(cfg.RulesDir)
		if rulesDir == "" {
			rulesDir = strings.TrimSpace(os.Getenv("OPENSCA_RULES_DIR"))
		}
		if rulesDir == "" {
			rulesDir = "/app/data/libpack/platform"
		}
		outPath = filepath.Join(rulesDir, "activity-snapshot.json")
	}
	token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	configuredMaxRepos := cfg.ActivityMaxRepos
	if configuredMaxRepos <= 0 {
		configuredMaxRepos = 200
	}
	maxRepos := effectiveActivityMaxRepos(token, configuredMaxRepos)
	if strings.TrimSpace(token) == "" && maxRepos < configuredMaxRepos {
		log.Printf("GITHUB_TOKEN 未配置：活动度刷新受匿名限流约束，本次最多抓取 %d 个仓库（配置 token 可提升到 %d）", maxRepos, configuredMaxRepos)
	}
	go func() {
		run := func() {
			if !acquireSchedulerLease(ctx, lease, "activity-refresh", interval) {
				return
			}
			runCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			changed, err := scan.EnsureActivitySnapshot(runCtx, outPath, token, maxRepos, interval, nil, time.Now())
			if err != nil {
				log.Printf("活动度快照刷新失败（后续按周期重试）: %v", err)
				return
			}
			if changed {
				log.Printf("活动度快照已刷新: %s", outPath)
			}
		}
		run()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
}
