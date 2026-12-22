// Package registrycfg 持久化私有仓库配置（Phase 3o）。
//
// 旧 Python service/registry.py 把配置放在进程内存 _registry_configs 中，
// 跨进程的定时任务（旧 worker / 当前 Go 调用的 registry_scan_bridge）看不到配置，
// 且旧 api 下线后配置丢失。本包与 Python 侧共用同一 JSON 文件：
//
//	$OPENSCA_REGISTRY_CONFIGS_FILE（优先）
//	否则 $DATA_DIR/registry_configs.json（默认 /app/data/registry_configs.json）
//
// 文件格式：{"version":1,"configs":{"<id>":{...}}}
// 写入采用临时文件 + chmod 0600 + rename，避免半截文件；凭据只存该文件，列表接口脱敏。
package registrycfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Config 是单个私有仓库配置（字段与 Python service/registry.py 对齐）。
type Config struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	RegistryType      string `json:"registry_type"`
	URL               string `json:"url"`
	Username          string `json:"username"`
	Password          string `json:"password,omitempty"`
	Token             string `json:"token,omitempty"`
	Repository        string `json:"repository"`
	Enabled           bool   `json:"enabled"`
	ScanIntervalHours int    `json:"scan_interval_hours"`
	CreatedAt         string `json:"created_at"`
	UpdatedAt         string `json:"updated_at,omitempty"`
}

// Masked 返回脱敏副本（去掉 password/token）。
func (c Config) Masked() Config {
	c.Password = ""
	c.Token = ""
	return c
}

// Input 是创建/更新仓库配置的请求体。
type Input struct {
	Name              string `json:"name"`
	RegistryType      string `json:"registry_type"`
	URL               string `json:"url"`
	Username          string `json:"username"`
	Password          string `json:"password"`
	Token             string `json:"token"`
	Repository        string `json:"repository"`
	Enabled           *bool  `json:"enabled"`
	ScanIntervalHours *int   `json:"scan_interval_hours"`
}

type fileData struct {
	Version int               `json:"version"`
	Configs map[string]Config `json:"configs"`
}

// Store 是文件持久化的仓库配置存储（并发安全）。
type Store struct {
	mu   sync.Mutex
	path string
	now  func() time.Time
}

// DefaultPath 解析配置文件路径。
func DefaultPath() string {
	if p := strings.TrimSpace(os.Getenv("OPENSCA_REGISTRY_CONFIGS_FILE")); p != "" {
		return p
	}
	if dir := strings.TrimSpace(os.Getenv("DATA_DIR")); dir != "" {
		return filepath.Join(dir, "registry_configs.json")
	}
	return "/app/data/registry_configs.json"
}

// New 打开/创建配置存储（文件不存在视为空配置）。
func New(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultPath()
	}
	s := &Store{path: path, now: time.Now}
	if _, err := os.Stat(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取仓库配置文件失败: %w", err)
	}
	return s, nil
}

// Path 返回配置文件路径。
func (s *Store) Path() string { return s.path }

// acquireFileLock 跨进程互斥（目录锁，兼容 Python 侧同名约定；15s 陈旧锁回收）。
func (s *Store) acquireFileLock() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("创建仓库配置目录失败: %w", err)
	}
	lockPath := s.path + ".lock"
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := os.Mkdir(lockPath, 0o700); err == nil {
			return nil
		} else if !os.IsExist(err) {
			return err
		}
		if info, err := os.Stat(lockPath); err == nil && time.Since(info.ModTime()) > 15*time.Second {
			_ = os.RemoveAll(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("获取仓库配置写锁超时")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (s *Store) releaseFileLock() { _ = os.RemoveAll(s.path + ".lock") }

func (s *Store) loadLocked() (fileData, error) {
	data := fileData{Version: 1, Configs: map[string]Config{}}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return data, nil
		}
		return data, fmt.Errorf("读取仓库配置文件失败: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return data, nil
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return data, fmt.Errorf("解析仓库配置文件失败: %w", err)
	}
	if data.Configs == nil {
		data.Configs = map[string]Config{}
	}
	if data.Version == 0 {
		data.Version = 1
	}
	return data, nil
}

func (s *Store) saveLocked(data fileData) error {
	if data.Version == 0 {
		data.Version = 1
	}
	if data.Configs == nil {
		data.Configs = map[string]Config{}
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化仓库配置失败: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建仓库配置目录失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".registry_configs-*.tmp")
	if err != nil {
		return fmt.Errorf("创建仓库配置临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("设置仓库配置文件权限失败: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入仓库配置失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭仓库配置文件失败: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("保存仓库配置失败: %w", err)
	}
	_ = os.Chmod(s.path, 0o600)
	return nil
}

// List 返回脱敏配置（按 id 排序）。
func (s *Store) List() ([]Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.loadLocked()
	if err != nil {
		return nil, err
	}
	out := make([]Config, 0, len(data.Configs))
	for _, cfg := range data.Configs {
		out = append(out, cfg.Masked())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// All 返回含凭据的全部配置（仅供执行侧使用）。
func (s *Store) All() ([]Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.loadLocked()
	if err != nil {
		return nil, err
	}
	out := make([]Config, 0, len(data.Configs))
	for _, cfg := range data.Configs {
		out = append(out, cfg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Upsert 创建或更新配置，返回配置 ID。
func (s *Store) Upsert(in Input) (string, error) {
	name := strings.TrimSpace(in.Name)
	regType := strings.ToLower(strings.TrimSpace(in.RegistryType))
	rawURL := strings.TrimSpace(in.URL)
	if name == "" {
		return "", errors.New("name 不能为空")
	}
	if regType == "" {
		return "", errors.New("registry_type 不能为空")
	}
	if rawURL == "" {
		return "", errors.New("url 不能为空")
	}
	id := slugifyID(name)
	if id == "" {
		return "", errors.New("name 无法生成合法配置 ID")
	}
	interval := 24
	if in.ScanIntervalHours != nil && *in.ScanIntervalHours > 0 {
		interval = *in.ScanIntervalHours
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.acquireFileLock(); err != nil {
		return "", err
	}
	defer s.releaseFileLock()
	data, err := s.loadLocked()
	if err != nil {
		return "", err
	}
	now := s.now().Format(time.RFC3339)
	createdAt := now
	if existing, ok := data.Configs[id]; ok && existing.CreatedAt != "" {
		createdAt = existing.CreatedAt
	}
	cfg := Config{
		ID:                id,
		Name:              name,
		RegistryType:      regType,
		URL:               rawURL,
		Username:          strings.TrimSpace(in.Username),
		Password:          in.Password,
		Token:             in.Token,
		Repository:        strings.TrimSpace(in.Repository),
		Enabled:           enabled,
		ScanIntervalHours: interval,
		CreatedAt:         createdAt,
		UpdatedAt:         now,
	}
	// 更新时若未提交凭据则保留旧值（避免列表页回填时误清空密钥）。
	if existing, ok := data.Configs[id]; ok {
		if cfg.Password == "" {
			cfg.Password = existing.Password
		}
		if cfg.Token == "" {
			cfg.Token = existing.Token
		}
	}
	data.Configs[id] = cfg
	if err := s.saveLocked(data); err != nil {
		return "", err
	}
	return id, nil
}

// Delete 删除配置，返回是否存在。
func (s *Store) Delete(id string) (bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.acquireFileLock(); err != nil {
		return false, err
	}
	defer s.releaseFileLock()
	data, err := s.loadLocked()
	if err != nil {
		return false, err
	}
	if _, ok := data.Configs[id]; !ok {
		return false, nil
	}
	delete(data.Configs, id)
	if err := s.saveLocked(data); err != nil {
		return false, err
	}
	return true, nil
}

// slugifyID 与旧 Python `name.lower().replace(" ", "-")` 保持同口径，并做路径安全清洗。
func slugifyID(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for _, r := range lower {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_':
			b.WriteRune(r)
			prevDash = false
		case r == '-' || r == ' ' || r == '.' || r == '/':
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}
