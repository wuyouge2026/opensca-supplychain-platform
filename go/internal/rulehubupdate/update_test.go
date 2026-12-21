package rulehubupdate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func waitState(t *testing.T, dir string, now time.Time) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := GetState(dir, now)
		if status, _ := st["status"].(string); status != "running" {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("更新任务未在预期时间内结束")
	return nil
}

func TestTriggerRunsAndWritesState(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)
	var gotArgs []string
	cfg := Config{
		HubURL: "http://hub:8300", Token: "tok", ClientRoot: "/opt/rulehub", LibpackRoot: "/opt/opensca/libpack/current",
		DataDir: dir, Channels: "platform,license-snapshot", Timeout: 5 * time.Second,
		Now: func() time.Time { return now },
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			gotArgs = append([]string{}, args...)
			return ExecResult{Stdout: "log line\n[{\"channel\":\"platform\",\"ok\":true}]\n", Stderr: "", ExitCode: 0}, nil
		},
	}
	res, err := Trigger(cfg, nil, true)
	if err != nil || res["status"] != "running" {
		t.Fatalf("Trigger: res=%v err=%v", res, err)
	}
	state := waitState(t, dir, now)
	if state["status"] != "done" || state["ok"] != true {
		t.Errorf("state 不符: %v", state)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"-m rulehub_client update", "--hub http://hub:8300", "--token tok", "--root /opt/opensca/libpack/current", "--channels platform,license-snapshot", "--force"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args 缺少 %q: %v", want, gotArgs)
		}
	}
	if results, ok := state["channelResults"].([]any); !ok || len(results) != 1 {
		t.Errorf("channelResults 解析不符: %v", state["channelResults"])
	}
}

func TestTriggerRejectsRunningAndRecoversStale(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)
	cfg := Config{HubURL: "http://hub", Token: "tok", ClientRoot: "/tmp", LibpackRoot: "/tmp/lib", DataDir: dir, Timeout: time.Second, Now: func() time.Time { return now }}
	if err := writeState(StatePath(dir), map[string]any{"status": "running", "started_at": now.Format("2006-01-02 15:04:05")}); err != nil {
		t.Fatal(err)
	}
	if _, err := Trigger(cfg, nil, false); !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("运行中应返回 ErrAlreadyRunning: %v", err)
	}
	// 超过 1800s 的 running 自愈为 interrupted，允许再次触发
	later := now.Add(31 * time.Minute)
	st := GetState(dir, later)
	if st["status"] != "interrupted" {
		t.Errorf("超时 running 应为 interrupted: %v", st)
	}
	// stale 后 GetState 返回 interrupted（不再阻止新任务），此处不真实触发子进程
}

func TestTriggerUnconfiguredAndTimeout(t *testing.T) {
	if _, err := Trigger(Config{}, nil, false); err == nil || !strings.Contains(err.Error(), "OPENSCA_RULEHUB_URL") {
		t.Errorf("未配置应报错: %v", err)
	}
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)
	cfg := Config{HubURL: "http://hub", Token: "tok", DataDir: dir, Timeout: time.Second, Now: func() time.Time { return now },
		Exec: func(ctx context.Context, name string, args []string, dir string, env []string, timeout time.Duration) (ExecResult, error) {
			return ExecResult{}, context.DeadlineExceeded
		}}
	if _, err := Trigger(cfg, nil, false); err != nil {
		t.Fatal(err)
	}
	st := waitState(t, dir, now)
	if st["status"] != "failed" || st["reason"] != "timeout" || st["exit_code"] != float64(-2) {
		t.Errorf("超时状态不符: %v", st)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), `"stdout": "`) && !strings.Contains(string(raw), `"stdout": ""`) {
		t.Errorf("超时不应保留 stdout: %s", raw)
	}
	if _, err := os.Stat(StatePath(dir)); err != nil {
		t.Errorf("状态文件应存在: %v", err)
	}
}
