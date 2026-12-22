package intelfeed

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"opensca/go/internal/scan"
)

func TestBuildAndWriteToDir_DedupesComponents(t *testing.T) {
	report := &scan.Report{
		EnhancedComponents: []scan.EnhancedComponent{
			{Component: scan.Component{Name: "lodash", Version: "4.17.20"}},
			{Component: scan.Component{Name: "lodash", Version: "4.17.20"}},
			{Component: scan.Component{Name: "requests", Version: "2.31.0"}},
		},
		AllFindings: []scan.Finding{
			{ComponentName: "lodash", ComponentVersion: "4.17.20"},
			{ComponentName: "openssl", ComponentVersion: "1.1.1"},
		},
	}
	dir := t.TempDir()
	path, err := WriteToDir(dir, report, "scan_123", "42", "demo", time.Unix(0, 0))
	if err != nil {
		t.Fatalf("WriteToDir: %v", err)
	}
	if filepath.Dir(path) != dir || filepath.Base(path) != "scan_123.json" {
		t.Fatalf("path = %s", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var feed Feed
	if err := json.Unmarshal(raw, &feed); err != nil {
		t.Fatalf("json: %v", err)
	}
	if feed.BusinessTaskID != "scan_123" || feed.ProjectID != "42" || feed.ProjectName != "demo" {
		t.Fatalf("feed metadata = %+v", feed)
	}
	if len(feed.Components) != 3 {
		t.Fatalf("components = %+v, want 3 deduped", feed.Components)
	}
	if feed.Components[0].Name != "lodash" || feed.Components[0].Version != "4.17.20" {
		t.Fatalf("first component = %+v", feed.Components[0])
	}
	if feed.Components[2].Name != "openssl" {
		t.Fatalf("fallback finding component missing: %+v", feed.Components)
	}
}

func TestWriteToDir_RejectsEmptyTaskID(t *testing.T) {
	if _, err := WriteToDir(t.TempDir(), &scan.Report{}, "", "", "", time.Now()); err == nil {
		t.Fatal("expected error for empty businessTaskID")
	}
}

func TestPruneDir_RetentionAndMaxFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for i := 0; i < 5; i++ {
		name := filepath.Join(dir, "scan-"+string(rune('a'+i))+".json")
		if err := os.WriteFile(name, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		mod := now.Add(-time.Duration(5-i) * time.Hour)
		if i == 0 {
			mod = now.Add(-40 * 24 * time.Hour) // 超过保留期
		}
		if err := os.Chtimes(name, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	// 保留最多 2 个、最长 30 天：a 过期删除，剩 b/c/d/e -> 保留最新 d/e。
	PruneDir(dir, now, 2, 30*24*time.Hour)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("remaining files = %d, want 2", len(entries))
	}
	for _, e := range entries {
		if e.Name() != "scan-d.json" && e.Name() != "scan-e.json" {
			t.Fatalf("unexpected remaining file %s", e.Name())
		}
	}
}
