// Package intelcollect 是 Phase 3j 的过渡实现：把旧 Python /api/intel/collect 与
// Celery intel_collect_task 的入口/调度迁入 Go（POST /api/intel/collect + 定时器），
// 采集执行体暂通过 python3 -m opensca_scanner.service.intel_bridge 调用现有 run_intel_cycle；
// 后续完成 Go 采集/匹配核心移植后替换 Exec 即可。
package intelcollect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

var ErrAlreadyRunning = errors.New("已有情报采集任务在运行，请稍候")

// ExecResult / ExecFunc 可注入用于测试。
type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type ExecFunc func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error)

type Config struct {
	PythonBin       string
	WorkDir         string
	ScanResultsPath string
	Timeout         time.Duration
	Exec            ExecFunc
}

func ConfigFromEnv() Config {
	py := strings.TrimSpace(os.Getenv("OPENSCA_PYTHON_BIN"))
	if py == "" {
		py = "python3"
	}
	workDir := strings.TrimSpace(os.Getenv("OPENSCA_INTEL_WORK_DIR"))
	if workDir == "" {
		workDir = "/app"
	}
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		dataDir = "/app/data"
	}
	scanResults := strings.TrimSpace(os.Getenv("OPENSCA_SCAN_RESULTS_PATH"))
	if scanResults == "" {
		scanResults = filepath.Join(dataDir, "scan_results.json")
	}
	timeout := 900 * time.Second
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_INTEL_COLLECT_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			timeout = d
		} else if d, err := time.ParseDuration(raw + "s"); err == nil && d > 0 {
			timeout = d
		}
	}
	return Config{PythonBin: py, WorkDir: workDir, ScanResultsPath: scanResults, Timeout: timeout}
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

// Run 执行一次情报采集（同步）；同一进程内并发调用返回 ErrAlreadyRunning。
func Run(ctx context.Context, cfg Config) (map[string]any, error) {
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
	tmp, err := os.CreateTemp("", "opensca-intel-collect-*.json")
	if err != nil {
		return nil, fmt.Errorf("创建情报采集结果文件失败: %w", err)
	}
	outPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(outPath)

	args := []string{"-m", "opensca_scanner.service.intel_bridge", "--out", outPath}
	env := append([]string{}, os.Environ()...)
	if strings.TrimSpace(cfg.ScanResultsPath) != "" {
		env = append(env, "OPENSCA_SCAN_RESULTS_PATH="+cfg.ScanResultsPath)
	}
	// 确保 cwd/app 在 PYTHONPATH（桥接模块位于 /app/opensca_scanner）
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
		return nil, fmt.Errorf("情报采集超时（%s）", cfg.Timeout)
	}
	if err != nil {
		return nil, fmt.Errorf("启动情报采集桥失败: %w", err)
	}
	if raw, readErr := os.ReadFile(outPath); readErr == nil && len(raw) > 0 {
		var payload struct {
			OK     bool           `json:"ok"`
			Result map[string]any `json:"result"`
			Error  string         `json:"error"`
		}
		if json.Unmarshal(raw, &payload) == nil {
			if payload.OK {
				if payload.Result == nil {
					payload.Result = map[string]any{}
				}
				return payload.Result, nil
			}
			return nil, fmt.Errorf("情报采集失败: %s", payload.Error)
		}
	}
	if res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if len(detail) > 400 {
			detail = detail[len(detail)-400:]
		}
		return nil, fmt.Errorf("情报采集失败（exit=%d）: %s", res.ExitCode, detail)
	}
	return nil, fmt.Errorf("情报采集未返回结果文件")
}
