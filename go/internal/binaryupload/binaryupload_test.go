package binaryupload

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRunParsesResult(t *testing.T) {
	var gotArgs []string
	cfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			gotArgs = append([]string{}, args...)
			outPath := args[len(args)-1]
			_ = os.WriteFile(outPath, []byte(`{"ok":true,"result":{"binary_id":"bin_1234","type":"elf","size":4,"project_id":"7"}}`), 0o600)
			return ExecResult{ExitCode: 0}, nil
		}}
	res, err := Run(context.Background(), cfg, "/tmp/upload.bin", "app.elf", "7")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res["binary_id"] != "bin_1234" || res["type"] != "elf" || res["project_id"] != "7" {
		t.Errorf("result 不符: %v", res)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"-m opensca_scanner.service.binary_bridge", "--file /tmp/upload.bin", "--filename app.elf", "--project-id 7"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args 缺少 %q: %v", want, gotArgs)
		}
	}
}

func TestRunMapsBridgeErrors(t *testing.T) {
	cfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			outPath := args[len(args)-1]
			_ = os.WriteFile(outPath, []byte(`{"ok":false,"error":"文件过大","status":413}`), 0o600)
			return ExecResult{ExitCode: 1}, nil
		}}
	_, err := Run(context.Background(), cfg, "/tmp/x", "x.bin", "")
	var uploadErr *UploadError
	if !errors.As(err, &uploadErr) || uploadErr.Status != 413 || uploadErr.Detail != "文件过大" {
		t.Errorf("应映射 413 错误: %v", err)
	}

	timeoutCfg := Config{PythonBin: "python3", WorkDir: "/app", Timeout: time.Second,
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			return ExecResult{}, context.DeadlineExceeded
		}}
	_, err = Run(context.Background(), timeoutCfg, "/tmp/x", "x.bin", "")
	if !errors.As(err, &uploadErr) || uploadErr.Status != 504 {
		t.Errorf("超时应返回 504: %v", err)
	}
}
