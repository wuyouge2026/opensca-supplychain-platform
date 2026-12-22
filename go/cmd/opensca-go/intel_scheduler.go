package main

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"time"

	"opensca/go/internal/intelcollect"
	"opensca/go/internal/leader"
)

// startIntelCollector 承接旧 Celery beat 的 intel-collect-every-6-hours：
// 默认 6h（OPENSCA_GO_INTEL_COLLECT_INTERVAL，<=0 关闭）；旧 worker/beat 设
// OPENSCA_GO_OWNS_INTEL_COLLECT=1 让 intel_collect_task 跳过，避免重复采集。
func startIntelCollector(ctx context.Context, lease *leader.Lease) {
	interval := 6 * time.Hour
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_GO_INTEL_COLLECT_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			log.Printf("OPENSCA_GO_INTEL_COLLECT_INTERVAL 非法（%s），使用默认 6h", raw)
		} else if d <= 0 {
			return
		} else {
			interval = d
		}
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !acquireSchedulerLease(ctx, lease, "intel-collect", interval) {
					continue
				}
				res, err := intelcollect.Run(ctx, intelcollect.ConfigFromEnv())
				if errors.Is(err, intelcollect.ErrAlreadyRunning) {
					continue
				}
				if err != nil {
					log.Printf("情报采集定时任务失败: %v", err)
					continue
				}
				log.Printf("情报采集定时任务完成: new_vulns=%v matches=%v findings_created=%v notifications=%v",
					res["new_vulns"], res["matches"], res["findings_created"], res["notifications"])
			}
		}
	}()
}
