package tasks

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func openTestRedis(t *testing.T) (*redis.Client, *RedisRegistry, context.Context) {
	t.Helper()
	url := strings.TrimSpace(os.Getenv("OPENSCA_TEST_REDIS_URL"))
	if url == "" {
		t.Skip("OPENSCA_TEST_REDIS_URL 未设置，跳过 Redis 集成测试")
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	client := redis.NewClient(opts)
	rr := NewRedisRegistry(client, time.Hour, 5000)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(func() {
		cancel()
		_ = rr.Close()
	})
	if err := client.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("flush test db: %v", err)
	}
	if err := rr.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	return client, rr, ctx
}

func TestRedisRegistryIntegration_ConcurrentConsumersExactlyOnce(t *testing.T) {
	_, rr, ctx := openTestRedis(t)
	const total = 12
	want := map[string]bool{}
	for i := 0; i < total; i++ {
		tk := rr.Create("biz-concurrent", map[string]any{"output_prefix": "p"})
		want[tk.ScannerTaskID] = true
		if err := rr.Enqueue(ctx, tk.ScannerTaskID); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
	}
	var mu sync.Mutex
	got := map[string]int{}
	var wg sync.WaitGroup
	readCtx, stop := context.WithCancel(ctx)
	defer stop()
	for i := 0; i < 2; i++ {
		wg.Add(1)
		consumer := "consumer-" + string(rune('a'+i))
		go func() {
			defer wg.Done()
			for {
				if readCtx.Err() != nil {
					return
				}
				msg, ok, err := rr.ReadGroup(readCtx, consumer, 200*time.Millisecond)
				if err != nil {
					return
				}
				if !ok {
					mu.Lock()
					done := len(got) >= total
					mu.Unlock()
					if done {
						return
					}
					continue
				}
				mu.Lock()
				got[msg.TaskID]++
				done := len(got) >= total
				mu.Unlock()
				ackCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = rr.Ack(ackCtx, msg.ID)
				cancel()
				if done {
					return
				}
			}
		}()
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(got) >= total
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != total {
		t.Fatalf("delivered %d unique tasks, want %d: %v", len(got), total, got)
	}
	for id, n := range got {
		if !want[id] || n != 1 {
			t.Fatalf("task %s delivered %d times / unknown=%v", id, n, !want[id])
		}
	}
}

func TestRedisRegistryIntegration_StreamTrimAndLeaseExpiry(t *testing.T) {
	client, rr, ctx := openTestRedis(t)
	rr.SetStreamMaxLen(100)
	const total = 1200
	for i := 0; i < total; i++ {
		tk := rr.Create("biz-trim", map[string]any{"output_prefix": "p"})
		if err := rr.Enqueue(ctx, tk.ScannerTaskID); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
	}
	length, err := client.XLen(ctx, redisTaskStream).Result()
	if err != nil {
		t.Fatalf("XLEN: %v", err)
	}
	if length >= total {
		t.Fatalf("stream not trimmed: XLEN=%d, want < %d", length, total)
	}
	if length == 0 {
		t.Fatalf("stream unexpectedly empty after trim")
	}

	// 租约过期后允许其他副本接管。
	tk := rr.Create("biz-lease-expiry", map[string]any{"output_prefix": "p"})
	ok, err := rr.AcquireLease(ctx, tk.ScannerTaskID, "consumer-a", 80*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("AcquireLease = %v, %v", ok, err)
	}
	time.Sleep(150 * time.Millisecond)
	if rr.LeaseHeld(ctx, tk.ScannerTaskID) {
		t.Fatal("lease should expire")
	}
	ok, err = rr.AcquireLease(ctx, tk.ScannerTaskID, "consumer-b", time.Minute)
	if err != nil || !ok {
		t.Fatalf("AcquireLease after expiry = %v, %v", ok, err)
	}
}
