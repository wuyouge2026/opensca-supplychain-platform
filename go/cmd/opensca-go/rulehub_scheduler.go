package main

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"time"

	"opensca/go/internal/leader"
	"opensca/go/internal/rulehubupdate"
)

// startRulehubUpdater 用 Go 定时器承接旧 Celery beat 的 rulehub-update-every-2-hours 调度：
// 默认 2h（OPENSCA_GO_RULEHUB_UPDATE_INTERVAL，<=0 关闭）；旧 beat 侧通过
// OPENSCA_GO_OWNS_RULEHUB_UPDATE=1 让 rulehub_update_task 直接跳过，避免重复执行。
func startRulehubUpdater(ctx context.Context, lease *leader.Lease) {
	interval := 2 * time.Hour
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_GO_RULEHUB_UPDATE_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			log.Printf("OPENSCA_GO_RULEHUB_UPDATE_INTERVAL 非法（%s），使用默认 2h", raw)
		} else if d <= 0 {
			return
		} else {
			interval = d
		}
	}
	if strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_TOKEN")) == "" {
		log.Printf("未配置 OPENSCA_RULEHUB_TOKEN，跳过 Go 侧 RuleHub 定时更新")
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !acquireSchedulerLease(ctx, lease, "rulehub-update", interval) {
					continue
				}
				res, err := rulehubupdate.Trigger(rulehubupdate.ConfigFromEnv(), nil, false)
				if errors.Is(err, rulehubupdate.ErrAlreadyRunning) {
					continue
				}
				if err != nil {
					log.Printf("RuleHub 定时更新触发失败: %v", err)
					continue
				}
				log.Printf("RuleHub 定时更新已触发: channels=%v", res["channels"])
			}
		}
	}()
}
