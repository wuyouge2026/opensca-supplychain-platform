package configstore

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestStore_ReloadsAcrossInstancesAndConcurrentMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system_config.json")
	s1, err := New(path)
	if err != nil {
		t.Fatalf("New s1: %v", err)
	}
	s2, err := New(path)
	if err != nil {
		t.Fatalf("New s2: %v", err)
	}

	// 文件缺失时默认 AI/LLM 开启（产品默认），显式 false 可覆盖。
	if got := s1.Get(); got["ai_enabled"] != true || got["llm_enabled"] != true {
		t.Fatalf("defaults = %#v, want ai/llm true", got)
	}
	if _, err := s1.Merge(map[string]any{"ai_enabled": false}); err != nil {
		t.Fatalf("Merge false: %v", err)
	}
	if got := s2.Get(); got["ai_enabled"] != false {
		t.Fatalf("s2 did not reload s1 write: %#v", got)
	}
	if _, err := s1.Merge(map[string]any{"ai_enabled": true}); err != nil {
		t.Fatalf("Merge true: %v", err)
	}
	if got := s2.Get(); got["ai_enabled"] != true {
		t.Fatalf("s2 did not reload restore: %#v", got)
	}

	// 两个实例并发写不同字段：跨副本文件锁 + 读最新后合并，不能互相覆盖。
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); _, errs[0] = s1.Merge(map[string]any{"ai_threshold": 0.42}) }()
	go func() { defer wg.Done(); _, errs[1] = s2.Merge(map[string]any{"llm_model": "Qwen-test"}) }()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent merge %d: %v", i, err)
		}
	}
	got := s1.Get()
	if got["ai_threshold"] != 0.42 || got["llm_model"] != "Qwen-test" {
		t.Fatalf("concurrent merge lost update: %#v", got)
	}
	// 文件权限仍为 0600（Windows 跳过）。
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		// Windows 的 chmod 语义不同，只在类 Unix 上严格要求
		if os.PathSeparator == '/' {
			t.Fatalf("perm = %o, want 0600", info.Mode().Perm())
		}
	}
}
