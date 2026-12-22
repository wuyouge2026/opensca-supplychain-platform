package leader

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLeaseIntegration_ExclusiveAndRelease(t *testing.T) {
	url := strings.TrimSpace(os.Getenv("OPENSCA_TEST_REDIS_URL"))
	if url == "" {
		t.Skip("OPENSCA_TEST_REDIS_URL 未设置，跳过 Redis 租约集成测试")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, err := New(url)
	if err != nil {
		t.Fatalf("New a: %v", err)
	}
	defer a.Close()
	b, err := New(url)
	if err != nil {
		t.Fatalf("New b: %v", err)
	}
	defer b.Close()
	key := "leader-test-" + time.Now().Format("150405.000000000")
	ok, err := a.TryAcquire(ctx, key, time.Minute)
	if err != nil || !ok {
		t.Fatalf("a acquire = %v, %v", ok, err)
	}
	ok, err = b.TryAcquire(ctx, key, time.Minute)
	if err != nil || ok {
		t.Fatalf("b acquire while held = %v, %v, want false", ok, err)
	}
	a.Release(ctx, key)
	ok, err = b.TryAcquire(ctx, key, time.Minute)
	if err != nil || !ok {
		t.Fatalf("b acquire after release = %v, %v", ok, err)
	}
	b.Release(ctx, key)
}
