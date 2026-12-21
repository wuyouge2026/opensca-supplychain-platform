package tasks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRegistryWithStore_PersistAndReload(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "opensca_go_tasks.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	reg, err := NewRegistryWithStore(store, time.Hour, 100)
	if err != nil {
		t.Fatalf("NewRegistryWithStore: %v", err)
	}
	if ids := reg.ResumableIDs(); len(ids) != 0 {
		t.Fatalf("空库不应有可恢复任务: %v", ids)
	}

	// 任务 A：完整走到完成
	a := reg.Create("biz-a", map[string]any{"business_task_id": "biz-a", "output_prefix": "r/a"})
	if _, ok := reg.MarkRunning(a.ScannerTaskID, 30, "正在扫描…"); !ok {
		t.Fatal("MarkRunning failed")
	}
	if _, ok := reg.ReportProgress(a.ScannerTaskID, 60, "引擎执行中"); !ok {
		t.Fatal("ReportProgress failed")
	}
	if _, ok := reg.Complete(a.ScannerTaskID, Result{
		Summary:          map[string]any{"total_findings": 2, "overall_score": 42.5},
		ResultObjectKey:  "r/a/result.json",
		ReportObjectKeys: []string{"r/a/report.json", "r/a/result.json"},
	}); !ok {
		t.Fatal("Complete failed")
	}

	// 任务 B：进程退出时仍在运行（模拟崩溃/重启）
	b := reg.Create("biz-b", map[string]any{"business_task_id": "biz-b", "output_prefix": "r/b"})
	if _, ok := reg.MarkRunning(b.ScannerTaskID, 40, "正在扫描…"); !ok {
		t.Fatal("MarkRunning(B) failed")
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// 重新打开（模拟 opensca-go 重启）
	store2, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenStore: %v", err)
	}
	defer store2.Close()
	reg2, err := NewRegistryWithStore(store2, time.Hour, 100)
	if err != nil {
		t.Fatalf("reopen NewRegistryWithStore: %v", err)
	}

	gotA, ok := reg2.Get(a.ScannerTaskID)
	if !ok {
		t.Fatal("重启后任务 A 丢失")
	}
	if gotA.Status != StatusCompleted || gotA.Progress != 100 || gotA.StageMessage != "扫描完成" {
		t.Errorf("任务 A 状态未持久化: %+v", gotA)
	}
	if gotA.ResultObjectKey != "r/a/result.json" || len(gotA.ReportObjectKeys) != 2 {
		t.Errorf("任务 A 结果键未持久化: %+v", gotA)
	}
	if gotA.Summary["total_findings"] != float64(2) && gotA.Summary["total_findings"] != 2 {
		t.Errorf("任务 A summary 未持久化: %v", gotA.Summary)
	}
	if gotA.Request["output_prefix"] != "r/a" || gotA.BusinessTaskID != "biz-a" {
		t.Errorf("任务 A 请求未持久化: %+v", gotA)
	}

	gotB, ok := reg2.Get(b.ScannerTaskID)
	if !ok {
		t.Fatal("重启后任务 B 丢失")
	}
	if gotB.Status != StatusQueued || gotB.Progress != 0 || gotB.StageMessage != "服务重启，任务重新排队" {
		t.Errorf("未完成任务应重置为 queued 待恢复: %+v", gotB)
	}
	ids := reg2.ResumableIDs()
	if len(ids) != 1 || ids[0] != b.ScannerTaskID {
		t.Errorf("ResumableIDs = %v, want [%s]", ids, b.ScannerTaskID)
	}
}

func TestStore_RedactsSecretsFromPersistedRequest(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tasks.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewRegistryWithStore(store, time.Hour, 100)
	if err != nil {
		t.Fatal(err)
	}
	task := reg.Create("biz-secret", map[string]any{
		"business_task_id": "biz-secret",
		"input_object_key": "uploads/biz-secret/pkg.zip",
		"output_prefix":    "results/biz-secret",
		"llm_api_key":      "sk-should-not-persist",
		"ai_api_key":       "sk-should-not-persist",
		"access_token":     "tok-should-not-persist",
		"db_password":      "pwd-should-not-persist",
		"client_secret":    "sec-should-not-persist",
	})
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// 直接把库文件当文本读：凭据明文字符串不得出现。
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sk-should-not-persist", "tok-should-not-persist", "pwd-should-not-persist", "sec-should-not-persist"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("任务库中泄露凭据明文: %s", secret)
		}
	}

	store2, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	reg2, err := NewRegistryWithStore(store2, time.Hour, 100)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reg2.Get(task.ScannerTaskID)
	if !ok {
		t.Fatal("任务丢失")
	}
	for _, key := range []string{"llm_api_key", "ai_api_key", "access_token", "db_password", "client_secret"} {
		if got.Request[key] != "" {
			t.Errorf("凭据字段 %s 应已清空，得到 %v", key, got.Request[key])
		}
	}
	if got.Request["input_object_key"] != "uploads/biz-secret/pkg.zip" || got.Request["output_prefix"] != "results/biz-secret" {
		t.Errorf("非凭据业务字段不应被误伤: %v", got.Request)
	}
}

func TestRegistryWithStore_CancelPersisted(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tasks.db")
	store, _ := OpenStore(dbPath)
	reg, err := NewRegistryWithStore(store, time.Hour, 100)
	if err != nil {
		t.Fatal(err)
	}
	c := reg.Create("biz-c", map[string]any{"business_task_id": "biz-c"})
	if _, changed, found := reg.Cancel(c.ScannerTaskID); !found || !changed {
		t.Fatalf("Cancel: found=%v changed=%v", found, changed)
	}
	store.Close()

	store2, _ := OpenStore(dbPath)
	defer store2.Close()
	reg2, err := NewRegistryWithStore(store2, time.Hour, 100)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reg2.Get(c.ScannerTaskID)
	if !ok || got.Status != StatusCancelled {
		t.Fatalf("取消状态未持久化: %+v", got)
	}
	if ids := reg2.ResumableIDs(); len(ids) != 0 {
		t.Errorf("已取消任务不应重新入队: %v", ids)
	}
}

func TestRegistryWithStore_TTLExpiredNotLoaded(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tasks.db")
	store, _ := OpenStore(dbPath)
	reg, err := NewRegistryWithStore(store, 30*time.Millisecond, 100)
	if err != nil {
		t.Fatal(err)
	}
	old := reg.Create("biz-old", map[string]any{"business_task_id": "biz-old"})
	time.Sleep(40 * time.Millisecond)
	store.Close()

	store2, _ := OpenStore(dbPath)
	defer store2.Close()
	reg2, err := NewRegistryWithStore(store2, 30*time.Millisecond, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg2.Get(old.ScannerTaskID); ok {
		t.Error("超过 TTL 的任务不应被加载")
	}
	if ids := reg2.ResumableIDs(); len(ids) != 0 {
		t.Errorf("过期任务不应重新入队: %v", ids)
	}
}

func TestOpenStore_Errors(t *testing.T) {
	if _, err := OpenStore(""); err == nil {
		t.Error("空路径应报错")
	}
	// 路径指向已存在的目录 → SQLite 无法创建数据库文件
	if store, err := OpenStore(t.TempDir()); err == nil {
		store.Close()
		t.Error("目录路径应报错")
	}
}
