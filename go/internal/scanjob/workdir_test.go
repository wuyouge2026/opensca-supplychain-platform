package scanjob

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupStaleWorkDirs(t *testing.T) {
	root := t.TempDir()
	stale := filepath.Join(root, "opensca-scan-go-stale")
	fresh := filepath.Join(root, "opensca-scan-go-fresh")
	other := filepath.Join(root, "depreach-live-test")
	for _, dir := range []string{stale, fresh, other} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(stale, old, old)
	_ = os.Chtimes(other, old, old)
	removed := CleanupStaleWorkDirs(root, 24*time.Hour, time.Now())
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("过期工作目录应被清理: %s", stale)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("新工作目录不应被清理: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("非扫描工作目录不应被清理: %v", err)
	}
	if n := CleanupStaleWorkDirs("", time.Hour, time.Now()); n != 0 {
		t.Errorf("空根目录应返回 0，得到 %d", n)
	}
}
