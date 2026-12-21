package configstore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStore_MemoryOnly(t *testing.T) {
	s, err := New("")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := s.Get(); len(got) != 0 {
		t.Fatalf("initial config not empty: %#v", got)
	}
	updated, err := s.Merge(map[string]any{"ai_enabled": true})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if updated["ai_enabled"] != true {
		t.Fatalf("Merge result = %#v", updated)
	}
}

func TestStore_PersistsAndReloadsAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "system_config.json")
	s, err := New(path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := s.Merge(map[string]any{"ai_enabled": true, "ai_threshold": 0.5}); err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config file not written: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("tmp file left behind: %v", err)
	}
	reloaded, err := New(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	got := reloaded.Get()
	if got["ai_enabled"] != true {
		t.Fatalf("reloaded ai_enabled = %#v", got["ai_enabled"])
	}
	if got["ai_threshold"] != 0.5 {
		t.Fatalf("reloaded ai_threshold = %#v", got["ai_threshold"])
	}
	// Get 返回副本：外部修改不影响存储
	got["ai_enabled"] = false
	if reloaded.Get()["ai_enabled"] != true {
		t.Fatalf("Get did not return a copy")
	}
}

func TestStore_CorruptFileReturnsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(path); err == nil {
		t.Fatalf("expected error for corrupt config file")
	}
}
