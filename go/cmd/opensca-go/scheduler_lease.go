package main

import (
	"context"
	"log"
	"time"

	"opensca/go/internal/leader"
)

// acquireSchedulerLease 多副本下每轮定时任务只允许一个副本执行。
// lease 为 nil（单副本/未启用 Redis）时直接放行；Redis 故障时返回 false（宁可不跑，避免重复）。
func acquireSchedulerLease(ctx context.Context, lease *leader.Lease, name string, ttl time.Duration) bool {
	if lease == nil {
		return true
	}
	ok, err := lease.TryAcquire(ctx, name, ttl)
	if err != nil {
		log.Printf("调度租约获取失败（跳过本轮 %s）: %v", name, err)
		return false
	}
	return ok
}
