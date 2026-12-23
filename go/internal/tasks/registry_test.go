package tasks

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestCreate_DefaultsToQueued(t *testing.T) {
	r := NewRegistry(time.Hour, 10)
	task := r.Create("biz-1", map[string]any{"callback_url": "http://x"})
	if len(task.ScannerTaskID) != 16 {
		t.Fatalf("scanner_task_id len = %d, want 16: %q", len(task.ScannerTaskID), task.ScannerTaskID)
	}
	if task.Status != StatusQueued || task.Progress != 0 || task.BusinessTaskID != "biz-1" {
		t.Fatalf("unexpected task: %+v", task)
	}
	if task.Summary == nil || task.ReportObjectKeys == nil {
		t.Fatalf("summary/report keys must be non-nil (JSON arrays/objects): %+v", task)
	}
	got, ok := r.Get(task.ScannerTaskID)
	if !ok || got.ScannerTaskID != task.ScannerTaskID {
		t.Fatalf("Get failed: %+v ok=%v", got, ok)
	}
}

func TestRegistry_ProgressMonotonicAndTerminalGuard(t *testing.T) {
	r := NewRegistry(time.Hour, 10)
	task := r.Create("biz-1", nil)
	id := task.ScannerTaskID

	if updated, ok := r.MarkRunning(id, 10, "started"); !ok || updated.Status != StatusRunning || updated.Progress != 10 {
		t.Fatalf("MarkRunning: %+v ok=%v", updated, ok)
	}
	if updated, ok := r.ReportProgress(id, 60, "half"); !ok || updated.Progress != 60 {
		t.Fatalf("ReportProgress 60: %+v ok=%v", updated, ok)
	}
	// 进度不能回退
	if updated, ok := r.ReportProgress(id, 20, "late"); !ok || updated.Progress != 60 {
		t.Fatalf("progress went backwards: %+v ok=%v", updated, ok)
	}
	// 完成
	done, ok := r.Complete(id, Result{
		Summary:          map[string]any{"total_findings": 2},
		ResultObjectKey:  "results/x/result.json",
		ReportObjectKeys: []string{"results/x/report.json"},
	})
	if !ok || done.Status != StatusCompleted || done.Progress != 100 || done.StageMessage != "扫描完成" {
		t.Fatalf("Complete: %+v ok=%v", done, ok)
	}
	// 终态后：迟到进度/失败/取消均不生效
	if _, ok := r.ReportProgress(id, 80, "late"); ok {
		t.Fatalf("progress accepted after terminal")
	}
	if _, ok := r.Fail(id, "late failure"); ok {
		t.Fatalf("fail accepted after terminal")
	}
	if _, changed, found := r.Cancel(id); !found || changed {
		t.Fatalf("cancel changed terminal task: changed=%v found=%v", changed, found)
	}
	if got, _ := r.Get(id); got.Status != StatusCompleted || got.Error != "" {
		t.Fatalf("terminal task mutated: %+v", got)
	}
}

func TestRegistry_CancelBeforeCompleteWins(t *testing.T) {
	r := NewRegistry(time.Hour, 10)
	task := r.Create("biz-1", nil)
	id := task.ScannerTaskID

	cancelled, changed, found := r.Cancel(id)
	if !found || !changed || cancelled.Status != StatusCancelled {
		t.Fatalf("Cancel: %+v changed=%v found=%v", cancelled, changed, found)
	}
	// 迟到的完成回调不得“复活”
	if _, ok := r.Complete(id, Result{Summary: map[string]any{"x": 1}}); ok {
		t.Fatalf("Complete accepted after cancel")
	}
	if got, _ := r.Get(id); got.Status != StatusCancelled {
		t.Fatalf("status = %q, want cancelled", got.Status)
	}
}

func TestRegistry_BoundedAndTTLEviction(t *testing.T) {
	r := NewRegistry(time.Hour, 2)
	t1 := r.Create("b1", nil)
	time.Sleep(2 * time.Millisecond)
	r2 := r.Create("b2", nil)
	time.Sleep(2 * time.Millisecond)
	if r.Len() != 2 {
		t.Fatalf("Len = %d, want 2", r.Len())
	}
	// 只有已终态任务可被容量淘汰；先完成最旧任务，再创建第三个。
	r.Complete(t1.ScannerTaskID, Result{})
	r3 := r.Create("b3", nil)
	if r.Len() != 2 {
		t.Fatalf("Len after max = %d, want 2", r.Len())
	}
	ids := []string{t1.ScannerTaskID, r2.ScannerTaskID, r3.ScannerTaskID}
	live := 0
	for _, id := range ids {
		if _, ok := r.Get(id); ok {
			live++
		}
	}
	if live != 2 {
		t.Fatalf("expected 2 live tasks after eviction, got %d", live)
	}

	// TTL 过期清理
	now := time.Now()
	r.ttl = time.Second
	r.now = func() time.Time { return now.Add(2 * time.Second) }
	r.Create("b4", nil)
	if r.Len() != 1 {
		t.Fatalf("Len after TTL eviction = %d, want 1", r.Len())
	}
}

func TestRegistry_ConcurrentAccess(t *testing.T) {
	r := NewRegistry(time.Hour, 100)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			task := r.Create(fmt.Sprintf("biz-%d", i), nil)
			r.MarkRunning(task.ScannerTaskID, 10, "")
			r.ReportProgress(task.ScannerTaskID, 50, "p")
			r.Complete(task.ScannerTaskID, Result{})
				r.Get(task.ScannerTaskID)
		}(i)
	}
	wg.Wait()
	if r.Len() != 20 {
		t.Fatalf("Len = %d, want 20", r.Len())
	}
}

func TestRegistry_CreateSameBusinessTaskIDIsIdempotent(t *testing.T) {
	r := NewRegistry(time.Hour, 10)
	first := r.Create("biz-same", nil)
	second := r.Create("biz-same", nil)
	if first.ScannerTaskID != second.ScannerTaskID || r.Len() != 1 {
		t.Fatalf("duplicate business_task_id created new task: %q vs %q len=%d", first.ScannerTaskID, second.ScannerTaskID, r.Len())
	}
	if got, ok := r.GetByBusinessTaskID("biz-same"); !ok || got.ScannerTaskID != first.ScannerTaskID {
		t.Fatalf("lookup by business id failed: %+v %v", got, ok)
	}
}
