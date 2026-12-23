package rulehubupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Package rulehubupdate 把旧 Celery rulehub_update_task / POST /api/rulehub/update
// 迁入 Go（Phase 3h）：执行体仍复用仓库内纯 stdlib 的 rulehub_client（Python 模块），
// Go 负责触发、状态文件、并发防重入与定时调度。
// 注意：需要 libpack 卷可写（opensca-go 以 rw 挂载，与旧 worker 一致）。

var ErrAlreadyRunning = errors.New("已有更新任务在运行，请稍候")

// ExecResult 是子进程执行结果；ExecFunc 可注入用于测试。
type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type ExecFunc func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error)

type Config struct {
	HubURL      string
	Token       string
	ClientRoot  string
	LibpackRoot string
	DataDir     string
	Channels    string
	Timeout     time.Duration
	PythonBin   string
	Now         func() time.Time
	Exec        ExecFunc
}

func ConfigFromEnv() Config {
	now := time.Now
	timeout := 900 * time.Second
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_TIMEOUT")); raw != "" {
		// 先按带单位解析（15m 是 15 分钟，不能先拼 s 变成 15ms）；纯数字才按秒处理。
		if secs, err := time.ParseDuration(raw); err == nil && secs > 0 {
			timeout = secs
		} else if secs, err := time.ParseDuration(raw + "s"); err == nil && secs > 0 {
			timeout = secs
		}
	}
	clientRoot := strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_CLIENT_ROOT"))
	if clientRoot == "" {
		clientRoot = "/opt/rulehub"
	}
	libpackRoot := strings.TrimSpace(os.Getenv("OPENSCA_LIBPACK_ROOT"))
	if libpackRoot == "" {
		libpackRoot = "/opt/opensca/libpack/current"
	}
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv("OUTPUT_DIR"))
	}
	if dataDir == "" {
		dataDir = "./data"
	}
	py := strings.TrimSpace(os.Getenv("OPENSCA_PYTHON_BIN"))
	if py == "" {
		py = "python3"
	}
	return Config{
		HubURL:      strings.TrimRight(strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_URL")), "/"),
		Token:       strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_TOKEN")),
		ClientRoot:  clientRoot,
		LibpackRoot: libpackRoot,
		DataDir:     dataDir,
		Channels:    strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_CHANNELS")),
		Timeout:     timeout,
		PythonBin:   py,
		Now:         now,
	}
}

// StatePath 返回更新任务状态文件（与旧 Python rulehub_tasks 同路径：DATA_DIR/rulehub/last-update.json）。
func StatePath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "./data"
	}
	return filepath.Join(dataDir, "rulehub", "last-update.json")
}

func writeState(path string, state map[string]any) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "last-update.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := renameWithRetry(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// renameWithRetry 在 Windows 上偶发目标文件被短暂占用（杀毒/索引器）时重试，
// 避免一次瞬时 Access denied 导致状态写入失败/测试偶发超时。
func renameWithRetry(src, dst string) error {
	var err error
	for i := 0; i < 10; i++ {
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return err
}

// GetState 读取最近一次更新状态；running 超过 1800s 自愈为 interrupted，并移除 stdout。
func GetState(dataDir string, now time.Time) map[string]any {
	raw, err := os.ReadFile(StatePath(dataDir))
	if err != nil {
		return map[string]any{"status": "idle"}
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil || state == nil {
		return map[string]any{"status": "idle"}
	}
	if status, _ := state["status"].(string); status == "running" {
		if started, _ := state["started_at"].(string); started != "" {
			if t, err := time.ParseInLocation("2006-01-02 15:04:05", started, time.Local); err == nil && now.Sub(t) > 1800*time.Second {
				state["status"] = "interrupted"
				state["reason"] = "更新任务超时未完成（可能进程重启），可重新触发"
			}
		}
	}
	delete(state, "stdout")
	return state
}

var (
	triggerMu sync.Mutex
	runMu     sync.Mutex
)

func execCommand(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if runCtx.Err() == context.DeadlineExceeded {
		return ExecResult{Stdout: stdout.String(), Stderr: stderr.String()}, context.DeadlineExceeded
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return ExecResult{Stdout: stdout.String(), Stderr: stderr.String()}, err
		}
	}
	return ExecResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exitCode}, nil
}

func parseChannelResults(stdout string) []any {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			var data []any
			if json.Unmarshal([]byte(line), &data) == nil {
				return data
			}
		}
	}
	return []any{}
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// Trigger 触发一次异步 RuleHub 更新：立即返回 running 状态并后台执行 rulehub_client。
func Trigger(cfg Config, channels []string, force bool) (map[string]any, error) {
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	if strings.TrimSpace(cfg.HubURL) == "" || strings.TrimSpace(cfg.Token) == "" {
		return nil, fmt.Errorf("未配置 OPENSCA_RULEHUB_URL / OPENSCA_RULEHUB_TOKEN")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 900 * time.Second
	}
	chans := append([]string{}, channels...)
	if len(chans) == 0 && strings.TrimSpace(cfg.Channels) != "" {
		for _, part := range strings.Split(cfg.Channels, ",") {
			if v := strings.TrimSpace(part); v != "" {
				chans = append(chans, v)
			}
		}
	}
	statePath := StatePath(cfg.DataDir)

	triggerMu.Lock()
	current := GetState(cfg.DataDir, now())
	if status, _ := current["status"].(string); status == "running" {
		triggerMu.Unlock()
		return nil, ErrAlreadyRunning
	}
	startedAt := now().Format("2006-01-02 15:04:05")
	running := map[string]any{"status": "running", "channels": chans, "started_at": startedAt}
	if err := writeState(statePath, running); err != nil {
		triggerMu.Unlock()
		return nil, err
	}
	triggerMu.Unlock()

	go runUpdate(cfg, chans, force, startedAt, statePath)
	return map[string]any{"status": "running", "channels": chans, "executor": "go"}, nil
}

func runUpdate(cfg Config, chans []string, force bool, startedAt, statePath string) {
	runMu.Lock()
	defer runMu.Unlock()
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	start := now()
	args := []string{"-m", "rulehub_client", "update", "--hub", cfg.HubURL, "--token", cfg.Token, "--root", cfg.LibpackRoot, "--json"}
	if len(chans) > 0 {
		args = append(args, "--channels", strings.Join(chans, ","))
	}
	if force {
		args = append(args, "--force")
	}
	env := append([]string{}, os.Environ()...)
	pythonPath := strings.TrimSpace(os.Getenv("PYTHONPATH"))
	if cfg.ClientRoot != "" {
		if pythonPath == "" {
			env = append(env, "PYTHONPATH="+cfg.ClientRoot)
		} else {
			env = append(env, "PYTHONPATH="+cfg.ClientRoot+string(os.PathListSeparator)+pythonPath)
		}
	}
	py := cfg.PythonBin
	if py == "" {
		py = "python3"
	}
	execFn := cfg.Exec
	if execFn == nil {
		execFn = execCommand
	}
	result, err := execFn(context.Background(), py, args, cfg.ClientRoot, env, cfg.Timeout)
	finished := now()
	elapsed := finished.Sub(start)
	res := map[string]any{
		"started_at":      startedAt,
		"finished_at":     finished.Format("2006-01-02 15:04:05"),
		"elapsed_seconds": float64(int(elapsed.Seconds()*10+0.5)) / 10,
		"skipped":         false,
		"channelResults":  parseChannelResults(result.Stdout),
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		res["ok"] = false
		res["status"] = "failed"
		res["exit_code"] = -2
		res["stdout"] = ""
		res["stderr"] = fmt.Sprintf("更新超时（>%s）", cfg.Timeout)
		res["reason"] = "timeout"
		res["channelResults"] = []any{}
	case err != nil:
		res["ok"] = false
		res["status"] = "failed"
		res["exit_code"] = -3
		res["stdout"] = ""
		res["stderr"] = err.Error()
		res["reason"] = "spawn-failed"
		res["channelResults"] = []any{}
	default:
		ok := result.ExitCode == 0
		res["ok"] = ok
		res["exit_code"] = result.ExitCode
		res["stdout"] = tail(result.Stdout, 4000)
		res["stderr"] = tail(result.Stderr, 2000)
		res["reason"] = "done"
		if ok {
			res["status"] = "done"
		} else {
			res["status"] = "failed"
			res["reason"] = fmt.Sprintf("exit=%d", result.ExitCode)
		}
	}
	if err := writeState(statePath, res); err != nil {
		log.Printf("写入 RuleHub 更新状态失败: %v", err)
	}
	log.Printf("RuleHub 更新完成: ok=%v elapsed=%.1fs", res["ok"], elapsed.Seconds())
}
