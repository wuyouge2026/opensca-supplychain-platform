// Package binaryupload 是 Phase 3k 的过渡实现：把旧 /api/binary/upload 入口迁入 Go，
// 文件以流式 multipart 落临时文件后调用 python3 -m opensca_scanner.service.binary_bridge
// （复用现有 ELF/PE/固件 / L1/L2 指纹分析实现；后续完成 Go 算法移植后替换 Exec）。
package binaryupload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type UploadError struct {
	Status int
	Detail string
}

func (e *UploadError) Error() string { return e.Detail }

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
	Exec      ExecFunc
}

func ConfigFromEnv() Config {
	py := strings.TrimSpace(os.Getenv("OPENSCA_PYTHON_BIN"))
	if py == "" {
		py = "python3"
	}
	workDir := strings.TrimSpace(os.Getenv("OPENSCA_BINARY_WORK_DIR"))
	if workDir == "" {
		workDir = "/app"
	}
	timeout := 600 * time.Second
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_BINARY_ANALYZE_TIMEOUT")); raw != "" {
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

// Run 调用 Python 桥分析临时文件；失败返回 *UploadError（含建议 HTTP 状态码）。
func Run(ctx context.Context, cfg Config, filePath, filename, projectID string) (map[string]any, error) {
	if cfg.PythonBin == "" {
		cfg.PythonBin = "python3"
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = "/app"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 600 * time.Second
	}
	tmp, err := os.CreateTemp("", "opensca-binary-result-*.json")
	if err != nil {
		return nil, &UploadError{Status: 500, Detail: "创建分析结果文件失败: " + err.Error()}
	}
	outPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(outPath)

	args := []string{"-m", "opensca_scanner.service.binary_bridge", "--file", filePath, "--filename", filename}
	if strings.TrimSpace(projectID) != "" {
		args = append(args, "--project-id", strings.TrimSpace(projectID))
	}
	args = append(args, "--out", outPath)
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
		return nil, &UploadError{Status: 504, Detail: fmt.Sprintf("二进制分析超时（%s）", cfg.Timeout)}
	}
	if err != nil {
		return nil, &UploadError{Status: 500, Detail: "启动二进制分析桥失败: " + err.Error()}
	}
	if raw, readErr := os.ReadFile(outPath); readErr == nil && len(raw) > 0 {
		var payload struct {
			OK     bool           `json:"ok"`
			Result map[string]any `json:"result"`
			Error  string         `json:"error"`
			Status int            `json:"status"`
		}
		if json.Unmarshal(raw, &payload) == nil {
			if payload.OK {
				if payload.Result == nil {
					payload.Result = map[string]any{}
				}
				return payload.Result, nil
			}
			status := payload.Status
			if status < 400 || status > 599 {
				status = 500
			}
			return nil, &UploadError{Status: status, Detail: payload.Error}
		}
	}
	if res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if len(detail) > 400 {
			detail = detail[len(detail)-400:]
		}
		return nil, &UploadError{Status: 500, Detail: fmt.Sprintf("二进制分析失败（exit=%d）: %s", res.ExitCode, detail)}
	}
	return nil, &UploadError{Status: 500, Detail: "二进制分析未返回结果文件"}
}
