// Package configstore is a small JSON-file-backed key/value store for the
// platform system config (replaces Python FileStorage's `system_config` key).
package configstore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// Store 是并发安全的系统配置存储；path 为空时仅驻留内存（测试用）。
type Store struct {
	mu   sync.Mutex
	path string
	data map[string]any
}

// New 加载已有 JSON 文件（不存在视为空配置）。
func New(path string) (*Store, error) {
	s := &Store{path: path, data: map[string]any{}}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return s, nil
	}
	var loaded map[string]any
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, err
	}
	if loaded != nil {
		s.data = loaded
	}
	// 配置可能包含 llm_api_key 等凭据，收紧权限为 0600。
	_ = os.Chmod(path, 0o600)
	return s, nil
}

// Get 返回配置副本。
func (s *Store) Get() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneMap(s.data)
}

// Merge 合并 patch 并原子持久化（临时文件 + rename）。
func (s *Store) Merge(patch map[string]any) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range patch {
		s.data[k] = v
	}
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneMap(s.data), nil
}

func (s *Store) persistLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	// 兼容旧版本创建的 0644 文件：原子替换后仍强制 0600。
	_ = os.Chmod(s.path, 0o600)
	return nil
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
