// Package rulehub is the Go implementation of the RuleHub rule/feature library center.
//
// Phase 1（移植中）：元数据存储、打包/发布/增量包、Bearer 认证、通道/版本/清单/包/下载/
// 上传/任务/自检 API 与 Python 版保持同一 HTTP 契约；上游同步执行器（platform/osv/
// github-tarball 等）尚待 Phase 1b 迁移，trigger_sync 会创建 job 并如实标记失败。
package rulehub

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config 是 RuleHub 运行配置（环境变量名与 Python 版一致）。
type Config struct {
	DataDir         string
	Host            string
	Port            int
	MaxUploadMB     int
	MaxDownloadMB   int
	SyncTimeout     int
	KeepVersions    int
	JobStaleSeconds int
	Version         string
}

// LoadConfig 从环境变量读取配置。
func LoadConfig() Config {
	return Config{
		DataDir:         envStr("RULEHUB_DATA_DIR", "./data"),
		Host:            envStr("RULEHUB_HOST", "0.0.0.0"),
		Port:            envInt("RULEHUB_PORT", 8300),
		MaxUploadMB:     envInt("RULEHUB_MAX_UPLOAD_MB", 2048),
		MaxDownloadMB:   envInt("RULEHUB_MAX_DOWNLOAD_MB", 2048),
		SyncTimeout:     envInt("RULEHUB_SYNC_TIMEOUT", 120),
		KeepVersions:    envInt("RULEHUB_KEEP_VERSIONS", 5),
		JobStaleSeconds: envInt("RULEHUB_JOB_STALE_SECONDS", 3600),
		Version:         envStr("OPENSCA_VERSION", "go-0.1.0"),
	}
}

func (c Config) DBPath() string       { return filepath.Join(c.DataDir, "rulehub.db") }
func (c Config) ObjectsDir() string   { return filepath.Join(c.DataDir, "objects") }
func (c Config) TmpDir() string       { return filepath.Join(c.DataDir, "tmp") }
func (c Config) HTTPCacheDir() string { return filepath.Join(c.DataDir, "http-cache") }

// EnsureDirs 创建数据目录。
func (c Config) EnsureDirs() error {
	for _, dir := range []string{c.DataDir, c.ObjectsDir(), c.TmpDir(), c.HTTPCacheDir()} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return n
	}
	return fallback
}

// TokenPair 是 name:token 形式的凭据对；同名（如 admin）可并存多个以支持轮换。
type TokenPair struct {
	Name  string
	Token string
}

// ParseTokenPairs 解析 RULEHUB_TOKENS（逗号分隔的 name:token）。
func ParseTokenPairs(raw string) []TokenPair {
	var pairs []TokenPair
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, value, ok := strings.Cut(item, ":")
		if ok && strings.TrimSpace(value) != "" {
			pairs = append(pairs, TokenPair{Name: strings.TrimSpace(name), Token: strings.TrimSpace(value)})
		}
	}
	return pairs
}

// LoadTokens 读取 RULEHUB_TOKENS；未配置时生成一次性管理员 Token（返回值 generated=true，
// 由调用方打印到启动日志）。
func LoadTokens() (pairs []TokenPair, generated bool) {
	pairs = ParseTokenPairs(os.Getenv("RULEHUB_TOKENS"))
	if len(pairs) > 0 {
		return pairs, false
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return []TokenPair{{Name: "admin", Token: "insecure-" + errors.New("random failed").Error()}}, true
	}
	return []TokenPair{{Name: "admin", Token: base64.RawURLEncoding.EncodeToString(buf)}}, true
}
