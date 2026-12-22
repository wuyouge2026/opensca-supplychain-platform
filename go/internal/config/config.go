// Package config loads process configuration from environment variables.
//
// 变量名沿用现有部署约定（OPENSCA_*），保证从 Python 服务切换到 Go 服务时
// 无需改 compose/.env 的变量名。
package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config 是 opensca-go 进程的运行时配置。
type Config struct {
	// Addr 是 HTTP 监听地址（默认 :8000，与 Python api 容器端口一致，便于灰度切换）。
	Addr string
	// InternalToken / InternalTokenPrevious 是 /api/internal/** 的服务间共享凭据
	// （与 Python 的 OPENSCA_INTERNAL_TOKEN 同一语义；Previous 用于轮换宽限）。
	InternalToken         string
	InternalTokenPrevious string
	// AllowedOutboundHosts 是出站 URL 校验白名单（对应 OPENSCA_ALLOWED_OUTBOUND_HOSTS）。
	AllowedOutboundHosts []string
	// DocURL / AIURL 是最小 Python sidecar 的基址（文档渲染 / AI）。
	DocURL string
	AIURL  string
	// ConfigFile 是系统配置 JSON 文件路径（替代 Python FileStorage 的 system_config 键）。
	ConfigFile string
	// CallbackTimeout 是扫描结果回调单次超时。
	CallbackTimeout time.Duration
	// TaskTimeout 是单个扫描任务上下文超时。
	TaskTimeout time.Duration
	// TaskTTL 是已完成任务在内存注册表中的保留时长。
	TaskTTL time.Duration
	// MaxTasks 是注册表条目硬上限（防止无界增长）。
	MaxTasks int
	// TaskDB 是任务注册表 SQLite 持久化路径（OPENSCA_GO_TASK_DB；空 = 纯内存）。
	// 非空时任务状态落盘，重启后未完成任务自动重新入队。
	TaskDB string
	// RedisURL 是多副本共享任务状态与队列的 Redis 地址（OPENSCA_GO_REDIS_URL）。
	// 非空时启用多副本模式：任务状态存 Redis，任务通过 Redis Stream 消费组分发；
	// TaskDB 在该模式下不再使用。
	RedisURL string
	// RedisWorkers 是每个副本内的并发消费协程数（OPENSCA_GO_REDIS_WORKERS，默认 2）。
	RedisWorkers int
	// RedisStreamMaxLen 是任务 Stream 的近似最大长度（OPENSCA_GO_REDIS_STREAM_MAXLEN，默认 10000）。
	RedisStreamMaxLen int64
	// HealthCheckDeps 控制 /health 是否探测 sidecar/MinIO 等依赖（OPENSCA_GO_HEALTH_CHECK_DEPS）。
	HealthCheckDeps bool
	// ScanWorkRoot 是扫描任务工作目录根（OPENSCA_GO_SCAN_WORK_ROOT；空 = 系统临时目录）。
	// 配置为与 opensca-ai 共享的卷路径（如 /app/data/scan-work）时，DepReach sidecar 可读取项目目录。
	ScanWorkRoot string
	// ActivityRefreshInterval / ActivityMaxRepos / ActivitySnapshotPath 控制 Go 内置
	// activity-snapshot.json 定时刷新（OPENSCA_GO_ACTIVITY_REFRESH_INTERVAL 默认 24h；<=0 关闭）。
	ActivityRefreshInterval time.Duration
	ActivityMaxRepos        int
	ActivitySnapshotPath    string
	// RunnerMode 是扫描任务执行器模式：unavailable（默认，占位 Runner 如实失败）
	// 或 scan（Go 扫描核心 + 对象存储，对应 OPENSCA_GO_RUNNER）。
	RunnerMode string
	// RulesDir 是 Go 扫描核心的规则数据目录（OPENSCA_RULES_DIR）。
	RulesDir string
	// Version 是二进制版本（构建时通过 -ldflags 注入，默认 dev）。
	Version string
}

// Load 从环境变量读取配置；未设置的项使用与现有部署兼容的默认值。
func Load() Config {
	return Config{
		Addr:                    env("OPENSCA_GO_ADDR", ":8000"),
		InternalToken:           strings.TrimSpace(os.Getenv("OPENSCA_INTERNAL_TOKEN")),
		InternalTokenPrevious:   strings.TrimSpace(os.Getenv("OPENSCA_INTERNAL_TOKEN_PREVIOUS")),
		AllowedOutboundHosts:    splitCSV(os.Getenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS")),
		DocURL:                  env("OPENSCA_DOC_URL", "http://opensca-doc:8000"),
		AIURL:                   env("OPENSCA_AI_URL", "http://opensca-ai:8000"),
		ConfigFile:              env("OPENSCA_GO_CONFIG_FILE", "/app/data/system_config.json"),
		CallbackTimeout:         envDuration("OPENSCA_GO_CALLBACK_TIMEOUT", 30*time.Second),
		TaskTimeout:             envDuration("OPENSCA_GO_TASK_TIMEOUT", 60*time.Minute),
		TaskTTL:                 envDuration("OPENSCA_GO_TASK_TTL", 24*time.Hour),
		MaxTasks:                envInt("OPENSCA_GO_MAX_TASKS", 1000),
		TaskDB:                  env("OPENSCA_GO_TASK_DB", ""),
		RedisURL:                strings.TrimSpace(os.Getenv("OPENSCA_GO_REDIS_URL")),
		RedisWorkers:            envInt("OPENSCA_GO_REDIS_WORKERS", 2),
		RedisStreamMaxLen:       envInt64("OPENSCA_GO_REDIS_STREAM_MAXLEN", 10000),
		HealthCheckDeps:         envBool("OPENSCA_GO_HEALTH_CHECK_DEPS", false),
		ScanWorkRoot:            env("OPENSCA_GO_SCAN_WORK_ROOT", ""),
		ActivityRefreshInterval: envDurationAllowZero("OPENSCA_GO_ACTIVITY_REFRESH_INTERVAL", 24*time.Hour),
		ActivityMaxRepos:        envInt("OPENSCA_GO_ACTIVITY_MAX_REPOS", 200),
		ActivitySnapshotPath:    env("OPENSCA_ACTIVITY_SNAPSHOT_PATH", ""),
		RunnerMode:              env("OPENSCA_GO_RUNNER", "unavailable"),
		RulesDir:                env("OPENSCA_RULES_DIR", ""),
		Version:                 env("OPENSCA_VERSION", "dev"),
	}
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	return fallback
}

// envDurationAllowZero 与 envDuration 类似，但允许显式 "0"/"0s" 表示禁用。
func envDurationAllowZero(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
		return d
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

func envInt64(key string, fallback int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
		return n
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if v := strings.ToLower(strings.TrimSpace(part)); v != "" {
			out = append(out, v)
		}
	}
	return out
}
