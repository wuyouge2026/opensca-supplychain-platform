package registryscan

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
	cfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			gotArgs = append([]string{}, args...)
			outPath := args[len(args)-1]
			_ = os.WriteFile(outPath, []byte(`{"ok":true,"result":[{"config_id":"nexus-1","status":"ok","components":2,"admission":{"allow":2},"denied":[]}]}`), 0o600)
			return ExecResult{ExitCode: 0}, nil
		}}
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res) != 1 || res[0].(map[string]any)["config_id"] != "nexus-1" {
		t.Errorf("result 不符: %v", res)
	}
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "-m opensca_scanner.service.registry_scan_bridge") || !strings.Contains(joined, "--out") {
		t.Errorf("args 不符: %v", gotArgs)
	}
}

func TestRunRejectsConcurrentAndErrors(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	cfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			close(started)
			<-release
			outPath := args[len(args)-1]
			_ = os.WriteFile(outPath, []byte(`{"ok":true,"result":[]}`), 0o600)
			return ExecResult{ExitCode: 0}, nil
		}}
	done := make(chan error, 1)
	go func() { _, err := Run(context.Background(), cfg); done <- err }()
	<-started
	if _, err := Run(context.Background(), cfg); !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("并发应返回 ErrAlreadyRunning: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("首次调用失败: %v", err)
	}

	errCfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			outPath := args[len(args)-1]
			_ = os.WriteFile(outPath, []byte(`{"ok":false,"error":"boom"}`), 0o600)
			return ExecResult{ExitCode: 1}, nil
		}}
	if _, err := Run(context.Background(), errCfg); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("应返回桥接错误: %v", err)
	}
}
