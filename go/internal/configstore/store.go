// Package configstore is a small JSON-file-backed key/value store for the
// platform system config (replaces Python FileStorage's `system_config` key).
package configstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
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
	if loaded == nil {
		loaded = map[string]any{}
	}
	s.data = withConfigDefaults(loaded)
	// 配置可能包含 llm_api_key 等凭据，收紧权限为 0600。
	_ = os.Chmod(path, 0o600)
	return s, nil
}

// Get 返回配置副本。
//
// 文件存储模式下每次读取前从磁盘重新加载（多副本共享同一 system_config.json，
// 避免副本 A PUT 后副本 B 长期持有旧内存配置）。文件不存在/读取失败时保留当前内存值。
func (s *Store) Get() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		if loaded, err := readConfigFile(s.path); err == nil {
			s.data = loaded
		} else if os.IsNotExist(err) {
			s.data = withConfigDefaults(s.data)
		}
	}
	return cloneMap(s.data)
}

// Merge 合并 patch 并原子持久化（临时文件 + rename）。
//
// 跨副本并发写使用 lock 目录互斥（路径 `<config>.lock`），在锁内重新读取最新磁盘配置后
// 再合并写回，避免两个副本同时更新不同字段时后者覆盖前者。
func (s *Store) Merge(patch map[string]any) (map[string]any, error) {
	if s.path == "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		for k, v := range patch {
			s.data[k] = v
		}
		return cloneMap(s.data), nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return nil, err
	}
	if err := s.acquireFileLock(); err != nil {
		return nil, err
	}
	defer s.releaseFileLock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if loaded, err := readConfigFile(s.path); err == nil {
		s.data = loaded
	} else if os.IsNotExist(err) {
		s.data = withConfigDefaults(s.data)
	}
	for k, v := range patch {
		s.data[k] = v
	}
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneMap(s.data), nil
}

func readConfigFile(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return withConfigDefaults(map[string]any{}), nil
	}
	var loaded map[string]any
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, err
	}
	if loaded == nil {
		loaded = map[string]any{}
	}
	return withConfigDefaults(loaded), nil
}

// withConfigDefaults 为文件存储模式补齐 AI/LLM 默认开关（当前产品默认开启）；
// 显式存为 false 的配置保持不变。
func withConfigDefaults(data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	if _, ok := data["ai_enabled"]; !ok {
		data["ai_enabled"] = true
	}
	if _, ok := data["llm_enabled"]; !ok {
		data["llm_enabled"] = true
	}
	return data
}

func (s *Store) acquireFileLock() error {
	lockPath := s.path + ".lock"
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := os.Mkdir(lockPath, 0o700); err == nil {
			return nil
		} else if !os.IsExist(err) {
			return fmt.Errorf("创建配置锁失败: %w", err)
		}
		// 进程崩溃遗留的锁：超过 15s 视为失效。
		if info, err := os.Stat(lockPath); err == nil && time.Since(info.ModTime()) > 15*time.Second {
			_ = os.RemoveAll(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("获取系统配置写锁超时")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (s *Store) releaseFileLock() {
	_ = os.RemoveAll(s.path + ".lock")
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
