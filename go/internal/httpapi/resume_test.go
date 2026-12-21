package httpapi

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"opensca/go/internal/config"
	"opensca/go/internal/scanjob"
	"opensca/go/internal/tasks"
)

// TestTaskStore_ResumesUnfinishedTasksAfterRestart 验证：进程重启后，
// 上次退出时仍为 running/queued 的任务从 SQLite 重新加载、重新入队并执行到完成。
func TestTaskStore_ResumesUnfinishedTasksAfterRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "opensca_go_tasks.db")

	// 模拟上一个进程：任务创建并进入 running 后进程退出（未完成）。
	store, err := tasks.OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	reg, err := tasks.NewRegistryWithStore(store, time.Hour, 100)
	if err != nil {
		t.Fatalf("NewRegistryWithStore: %v", err)
	}
	pre := reg.Create("biz-resume", map[string]any{"business_task_id": "biz-resume", "output_prefix": "r/resume"})
	if _, ok := reg.MarkRunning(pre.ScannerTaskID, 40, "正在扫描…"); !ok {
		t.Fatal("MarkRunning failed")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// 新进程启动：New 应加载库并重新入队执行。
	runner := &fakeRunner{
		started: make(chan struct{}),
		result:  scanjob.Result{Summary: map[string]any{"total_findings": 3}, ResultObjectKey: "r/resume/result.json"},
	}
	ts := newTestServer(t, runner, func(c *config.Config) {
		c.TaskDB = dbPath
	})

	select {
	case <-runner.started:
	case <-time.After(5 * time.Second):
		t.Fatal("重启后未重新执行未完成任务")
	}

	// 等待任务状态落为 completed 并可查询。
	deadline := time.Now().Add(5 * time.Second)
	var last map[string]any
	for {
		status, body := doJSON(t, "GET", ts.URL+"/api/internal/scanner/tasks/"+pre.ScannerTaskID, testToken, nil, nil)
		if status == 200 {
			last = body
			if body["status"] == "completed" {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("恢复任务未达到 completed: status=%d body=%v", status, last)
		}
		time.Sleep(20 * time.Millisecond)
	}

	runner.mu.Lock()
	got := runner.got
	runner.mu.Unlock()
	if got == nil || got["business_task_id"] != "biz-resume" {
		t.Errorf("恢复执行时请求丢失: %v", got)
	}
}

func TestTaskStore_ResumeHydratesLLMKeyFromConfig(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tasks.db")
	cfgPath := filepath.Join(dir, "system_config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"llm_api_key":"sk-from-config","llm_endpoint":"https://llm.example.invalid/v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := tasks.OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := tasks.NewRegistryWithStore(store, time.Hour, 100)
	if err != nil {
		t.Fatal(err)
	}
	pre := reg.Create("biz-llm", map[string]any{
		"business_task_id": "biz-llm", "output_prefix": "r/llm",
		"enable_llm": true, "llm_api_key": "", "llm_endpoint": "",
	})
	if _, ok := reg.MarkRunning(pre.ScannerTaskID, 10, "running"); !ok {
		t.Fatal("MarkRunning failed")
	}
	_ = store.Close()

	runner := &fakeRunner{started: make(chan struct{}), result: scanjob.Result{Summary: map[string]any{"total_findings": 0}}}
	ts := newTestServer(t, runner, func(c *config.Config) {
		c.TaskDB = dbPath
		c.ConfigFile = cfgPath
	})
	_ = ts
	select {
	case <-runner.started:
	case <-time.After(5 * time.Second):
		t.Fatal("恢复任务未执行")
	}
	runner.mu.Lock()
	got := runner.got
	runner.mu.Unlock()
	if got == nil || got["llm_api_key"] != "sk-from-config" || got["llm_endpoint"] != "https://llm.example.invalid/v1" {
		t.Errorf("恢复任务未从 Go 配置回填 LLM 凭据: %v", got)
	}
}
