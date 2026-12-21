package intelcollect

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRunInvokesBridgeAndParsesResult(t *testing.T) {
	var gotArgs []string
	var gotEnv []string
	cfg := Config{
		PythonBin: "python3", WorkDir: "/app", ScanResultsPath: "/app/data/scan_results.json", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			gotArgs = append([]string{}, args...)
			gotEnv = append([]string{}, env...)
			outPath := args[len(args)-1]
			_ = os.WriteFile(outPath, []byte(`{"ok":true,"result":{"new_vulns":3,"matches":2,"findings_created":1,"notifications":0}}`), 0o600)
			return ExecResult{ExitCode: 0}, nil
		},
	}
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res["new_vulns"] != float64(3) || res["matches"] != float64(2) {
		t.Errorf("result 不符: %v", res)
	}
	if len(gotArgs) < 3 || gotArgs[0] != "-m" || gotArgs[1] != "opensca_scanner.service.intel_bridge" || gotArgs[2] != "--out" {
		t.Errorf("args 不符: %v", gotArgs)
	}
	joinedEnv := strings.Join(gotEnv, "\n")
	if !strings.Contains(joinedEnv, "OPENSCA_SCAN_RESULTS_PATH=/app/data/scan_results.json") {
		t.Errorf("环境变量缺少 scan_results 路径")
	}
}

func TestRunReturnsBridgeError(t *testing.T) {
	cfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			outPath := args[len(args)-1]
			_ = os.WriteFile(outPath, []byte(`{"ok":false,"error":"boom"}`), 0o600)
			return ExecResult{Stderr: "boom", ExitCode: 1}, nil
		}}
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("应返回桥接错误: %v", err)
	}
}

func TestRunRejectsConcurrentAndTimeout(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	cfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			close(started)
			<-release
			return ExecResult{}, nil
		}}
	done := make(chan error, 1)
	go func() {
		_, err := Run(context.Background(), cfg)
		done <- err
	}()
	<-started
	if _, err := Run(context.Background(), cfg); !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("并发调用应返回 ErrAlreadyRunning: %v", err)
	}
	close(release)
	<-done

	timeoutCfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			return ExecResult{}, context.DeadlineExceeded
		}}
	if _, err := Run(context.Background(), timeoutCfg); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Errorf("超时应返回明确错误: %v", err)
	}
}
