package tasks

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestEncodeRedisTask_SanitizesSecret(t *testing.T) {
	task := &Task{
		ScannerTaskID:  "id-1",
		BusinessTaskID: "biz-1",
		Status:         StatusQueued,
		Summary:        map[string]any{},
		Request: map[string]any{
			"output_prefix": "p",
			"enable_llm":    true,
			"llm_api_key":   "super-secret-key",
			"repo_url":      "https://user:url-secret@git.example.com/team/repo.git",
		},
	}
	raw, err := encodeRedisTask(task)
	if err != nil {
		t.Fatalf("encodeRedisTask: %v", err)
	}
	if strings.Contains(string(raw), "super-secret-key") || strings.Contains(string(raw), "url-secret") {
		t.Fatalf("encoded task leaked secret: %s", raw)
	}
	got, err := decodeRedisTask(raw)
	if err != nil {
		t.Fatalf("decodeRedisTask: %v", err)
	}
	if got.ScannerTaskID != "id-1" || got.BusinessTaskID != "biz-1" {
		t.Fatalf("decoded ids = %q/%q", got.ScannerTaskID, got.BusinessTaskID)
	}
	if key, _ := got.Request["llm_api_key"].(string); key != "" {
		t.Fatalf("decoded llm_api_key = %q, want empty", key)
	}
	if repoURL, _ := got.Request["repo_url"].(string); repoURL != "https://git.example.com/team/repo.git" {
		t.Fatalf("decoded repo_url = %q, want userinfo stripped", repoURL)
	}
}

// TestRedisRegistryIntegration 需要真实 Redis；通过 OPENSCA_TEST_REDIS_URL 指定
// 专用测试库（例如 redis://redis:6379/15），未设置时跳过。
func TestRedisRegistryIntegration(t *testing.T) {
	url := strings.TrimSpace(os.Getenv("OPENSCA_TEST_REDIS_URL"))
	if url == "" {
		t.Skip("OPENSCA_TEST_REDIS_URL 未设置，跳过 Redis 集成测试")
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	client := redis.NewClient(opts)
	rr := NewRedisRegistry(client, time.Hour, 100)
	defer rr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("flush test db: %v", err)
	}
	if err := rr.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}

	// 创建、脱敏、取回、队列读取、状态流转。
	t1 := rr.Create("biz-1", map[string]any{"output_prefix": "p", "llm_api_key": "secret"})
	if err := rr.Enqueue(ctx, t1.ScannerTaskID); err != nil {
		t.Fatalf("Enqueue t1: %v", err)
	}
	raw, err := client.Get(ctx, rr.taskKey(t1.ScannerTaskID)).Result()
	if err != nil {
		t.Fatalf("redis get raw: %v", err)
	}
	if strings.Contains(raw, "secret") {
		t.Fatalf("redis task record leaked secret: %s", raw)
	}
	got, ok := rr.Get(t1.ScannerTaskID)
	if !ok || got.Status != StatusQueued {
		t.Fatalf("Get = %+v, ok=%v", got, ok)
	}
	msg, ok, err := rr.ReadGroup(ctx, "consumer-a", time.Second)
	if err != nil || !ok || msg.TaskID != t1.ScannerTaskID {
		t.Fatalf("ReadGroup = %+v ok=%v err=%v", msg, ok, err)
	}
	if _, ok := rr.MarkRunning(t1.ScannerTaskID, 20, "running"); !ok {
		t.Fatal("MarkRunning failed")
	}
	// 进度单调不回退。
	if cur, ok := rr.ReportProgress(t1.ScannerTaskID, 10, "lower"); !ok || cur.Progress != 20 {
		t.Fatalf("ReportProgress = %+v ok=%v, want 20", cur, ok)
	}
	if cur, ok := rr.Complete(t1.ScannerTaskID, Result{Summary: map[string]any{"k": "v"}}); !ok || cur.Status != StatusCompleted || cur.Progress != 100 {
		t.Fatalf("Complete = %+v ok=%v", cur, ok)
	}
	if err := rr.Ack(ctx, msg.ID); err != nil {
		t.Fatalf("Ack: %v", err)
	}

	// 取消为终态，后续完成请求被忽略。
	t2 := rr.Create("biz-2", map[string]any{"output_prefix": "p2"})
	if err := rr.Enqueue(ctx, t2.ScannerTaskID); err != nil {
		t.Fatalf("Enqueue t2: %v", err)
	}
	msg2, ok, err := rr.ReadGroup(ctx, "consumer-a", time.Second)
	if err != nil || !ok || msg2.TaskID != t2.ScannerTaskID {
		t.Fatalf("ReadGroup t2 = %+v ok=%v err=%v", msg2, ok, err)
	}
	_ = rr.Ack(ctx, msg2.ID)
	if cur, changed, found := rr.Cancel(t2.ScannerTaskID); !found || !changed || cur.Status != StatusCancelled {
		t.Fatalf("Cancel = %+v changed=%v found=%v", cur, changed, found)
	}
	if _, changed := rr.Complete(t2.ScannerTaskID, Result{}); changed {
		t.Fatal("Complete on cancelled task changed state")
	}

	// 租约互斥与自动认领。
	t3 := rr.Create("biz-3", map[string]any{"output_prefix": "p3"})
	if err := rr.Enqueue(ctx, t3.ScannerTaskID); err != nil {
		t.Fatalf("Enqueue t3: %v", err)
	}
	mo, ok, err := rr.ReadGroup(ctx, "consumer-a", time.Second)
	if err != nil || !ok || mo.TaskID != t3.ScannerTaskID {
		t.Fatalf("ReadGroup t3 = %+v ok=%v err=%v", mo, ok, err)
	}
	acquired, err := rr.AcquireLease(ctx, t3.ScannerTaskID, "consumer-a", time.Minute)
	if err != nil || !acquired {
		t.Fatalf("AcquireLease = %v, %v", acquired, err)
	}
	if again, _ := rr.AcquireLease(ctx, t3.ScannerTaskID, "consumer-b", time.Minute); again {
		t.Fatal("AcquireLease allowed second owner")
	}
	if still, err := rr.RefreshLease(ctx, t3.ScannerTaskID, "consumer-a", time.Minute); err != nil || !still {
		t.Fatalf("RefreshLease = %v, %v", still, err)
	}
	if !rr.LeaseHeld(ctx, t3.ScannerTaskID) {
		t.Fatal("LeaseHeld = false, want true")
	}
	rr.ReleaseLease(ctx, t3.ScannerTaskID, "consumer-a")
	if rr.LeaseHeld(ctx, t3.ScannerTaskID) {
		t.Fatal("LeaseHeld = true after release")
	}
	time.Sleep(30 * time.Millisecond)
	claimed, err := rr.AutoClaim(ctx, "consumer-b", 10*time.Millisecond)
	if err != nil {
		t.Fatalf("AutoClaim: %v", err)
	}
	foundClaim := false
	for _, m := range claimed {
		if m.TaskID == t3.ScannerTaskID && m.ID == mo.ID {
			foundClaim = true
		}
	}
	if !foundClaim {
		t.Fatalf("AutoClaim = %+v, want task %s", claimed, t3.ScannerTaskID)
	}
}
