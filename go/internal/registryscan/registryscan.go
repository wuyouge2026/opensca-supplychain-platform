// Package registryscan 是 Phase 3l 的过渡实现：把旧 Celery scan_registries_task 调度迁入 Go，
// 执行体通过 python3 -m opensca_scanner.service.registry_scan_bridge 复用现有私有仓库扫描/
// 准入评估逻辑（后续 Go 移植后替换 Exec）。
package registryscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

var ErrAlreadyRunning = errors.New("已有私有仓库扫描任务在运行，请稍候")

type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type ExecFunc func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error)

type Config struct {
	PythonBin string
	WorkDir   string
	Timeout   time.Duration
	// ConfigID 非空时仅扫描指定私有仓库配置（手动扫描用）。
	ConfigID string
	Exec     ExecFunc
}

func ConfigFromEnv() Config {
	py := strings.TrimSpace(os.Getenv("OPENSCA_PYTHON_BIN"))
	if py == "" {
		py = "python3"
	}
	workDir := strings.TrimSpace(os.Getenv("OPENSCA_REGISTRY_WORK_DIR"))
	if workDir == "" {
		workDir = "/app"
	}
	timeout := 900 * time.Second
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_REGISTRY_SCAN_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			timeout = d
		} else if d, err := time.ParseDuration(raw + "s"); err == nil && d > 0 {
			timeout = d
		}
	}
	return Config{PythonBin: py, WorkDir: workDir, Timeout: timeout}
}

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

var running atomic.Bool

// Run 同步执行一次私有仓库扫描，返回每个仓库的结果列表。
func Run(ctx context.Context, cfg Config) ([]any, error) {
	if !running.CompareAndSwap(false, true) {
		return nil, ErrAlreadyRunning
	}
	defer running.Store(false)
	if cfg.PythonBin == "" {
		cfg.PythonBin = "python3"
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = "/app"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 900 * time.Second
	}
	tmp, err := os.CreateTemp("", "opensca-registry-scan-*.json")
	if err != nil {
		return nil, fmt.Errorf("创建仓库扫描结果文件失败: %w", err)
	}
	outPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(outPath)

	args := []string{"-m", "opensca_scanner.service.registry_scan_bridge", "--out", outPath}
	if strings.TrimSpace(cfg.ConfigID) != "" {
		args = append(args, "--config-id", strings.TrimSpace(cfg.ConfigID))
	}
	env := append([]string{}, os.Environ()...)
	pythonPath := strings.TrimSpace(os.Getenv("PYTHONPATH"))
	if pythonPath == "" {
		env = append(env, "PYTHONPATH="+cfg.WorkDir)
	} else if !strings.Contains(pythonPath, cfg.WorkDir) {
		env = append(env, "PYTHONPATH="+cfg.WorkDir+string(os.PathListSeparator)+pythonPath)
	}
	execFn := cfg.Exec
	if execFn == nil {
		execFn = execCommand
	}
	res, err := execFn(ctx, cfg.PythonBin, args, cfg.WorkDir, env, cfg.Timeout)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("私有仓库扫描超时（%s）", cfg.Timeout)
	}
	if err != nil {
		return nil, fmt.Errorf("启动私有仓库扫描桥失败: %w", err)
	}
	if raw, readErr := os.ReadFile(outPath); readErr == nil && len(raw) > 0 {
		var payload struct {
			OK     bool   `json:"ok"`
			Result []any  `json:"result"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(raw, &payload) == nil {
			if payload.OK {
				if payload.Result == nil {
					payload.Result = []any{}
				}
				return payload.Result, nil
			}
			return nil, fmt.Errorf("私有仓库扫描失败: %s", payload.Error)
		}
	}
	if res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if len(detail) > 400 {
			detail = detail[len(detail)-400:]
		}
		return nil, fmt.Errorf("私有仓库扫描失败（exit=%d）: %s", res.ExitCode, detail)
	}
	return nil, fmt.Errorf("私有仓库扫描未返回结果文件")
}
