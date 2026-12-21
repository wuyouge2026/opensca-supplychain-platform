package tasks

import (
	"testing"
	"time"
)

func TestRedisRegistryIntegration_CreateAndEnqueueAtomic(t *testing.T) {
	client, rr, ctx := openTestRedis(t)
	before, err := client.XLen(ctx, redisTaskStream).Result()
	if err != nil {
		t.Fatalf("XLEN: %v", err)
	}
	tk, err := rr.CreateAndEnqueueChecked("biz-atomic", map[string]any{"output_prefix": "p", "repo_url": "https://u:p@example.com/r.git"})
	if err != nil {
		t.Fatalf("CreateAndEnqueueChecked: %v", err)
	}
	got, ok, err := rr.GetChecked(tk.ScannerTaskID)
	if err != nil || !ok || got.Status != StatusQueued {
		t.Fatalf("GetChecked = %+v ok=%v err=%v", got, ok, err)
	}
	if repoURL, _ := got.Request["repo_url"].(string); repoURL != "https://example.com/r.git" {
		t.Fatalf("repo_url = %q, want sanitized", repoURL)
	}
	after, err := client.XLen(ctx, redisTaskStream).Result()
	if err != nil {
		t.Fatalf("XLEN after: %v", err)
	}
	if after != before+1 {
		t.Fatalf("XLEN = %d, want %d (exactly one stream entry)", after, before+1)
	}
	msg, ok, err := rr.ReadGroup(ctx, "atomic-consumer", time.Second)
	if err != nil || !ok || msg.TaskID != tk.ScannerTaskID {
		t.Fatalf("ReadGroup = %+v ok=%v err=%v", msg, ok, err)
	}
	_ = rr.Ack(ctx, msg.ID)
}
