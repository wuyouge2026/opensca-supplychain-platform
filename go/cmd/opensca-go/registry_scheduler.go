package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"opensca/go/internal/leader"
	"opensca/go/internal/registryscan"
)

// runRegistryScan 实现 `opensca-go scan-registries`：立即执行一次私有仓库扫描（对应旧 Celery scan_registries_task）。
func runRegistryScan(args []string) int {
	fs := flag.NewFlagSet("scan-registries", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	res, err := registryscan.Run(context.Background(), registryscan.ConfigFromEnv())
	if errors.Is(err, registryscan.ErrAlreadyRunning) {
		fmt.Fprintln(os.Stderr, "已有私有仓库扫描任务在运行")
		return 1
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-registries 失败: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(map[string]any{"results": res, "count": len(res)}, "", "  ")
	fmt.Println(string(raw))
	return 0
}

// startRegistryScanner 承接旧 Celery beat 的 registry-scan-every-24-hours：
// 默认 24h（OPENSCA_GO_REGISTRY_SCAN_INTERVAL，<=0 关闭）；旧 worker/beat 设
// OPENSCA_GO_OWNS_SCAN_REGISTRIES=1 让 scan_registries_task 跳过，避免重复扫描。
func startRegistryScanner(ctx context.Context, lease *leader.Lease) {
	interval := 24 * time.Hour
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_GO_REGISTRY_SCAN_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			log.Printf("OPENSCA_GO_REGISTRY_SCAN_INTERVAL 非法（%s），使用默认 24h", raw)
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
				if !acquireSchedulerLease(ctx, lease, "registry-scan", interval) {
					continue
				}
				res, err := registryscan.Run(ctx, registryscan.ConfigFromEnv())
				if errors.Is(err, registryscan.ErrAlreadyRunning) {
					continue
				}
				if err != nil {
					log.Printf("私有仓库定时扫描失败: %v", err)
					continue
				}
				failed := 0
				for _, item := range res {
					if m, ok := item.(map[string]any); ok && m["status"] == "error" {
						failed++
					}
				}
				log.Printf("私有仓库定时扫描完成: registries=%d failed=%d", len(res), failed)
			}
		}
	}()
}
