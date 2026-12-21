package httpapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"opensca/go/internal/tasks"
)

type failingTaskBackend struct{}

func (failingTaskBackend) Create(string, map[string]any) tasks.Task { return tasks.Task{} }
func (failingTaskBackend) Get(string) (tasks.Task, bool)            { return tasks.Task{}, false }
func (failingTaskBackend) MarkRunning(string, int, string) (tasks.Task, bool) {
	return tasks.Task{}, false
}
func (failingTaskBackend) ReportProgress(string, int, string) (tasks.Task, bool) {
	return tasks.Task{}, false
}
func (failingTaskBackend) Complete(string, tasks.Result) (tasks.Task, bool) {
	return tasks.Task{}, false
}
func (failingTaskBackend) Fail(string, string) (tasks.Task, bool) { return tasks.Task{}, false }
func (failingTaskBackend) Cancel(string) (tasks.Task, bool, bool) { return tasks.Task{}, false, false }
func (failingTaskBackend) Close() error                           { return nil }
func (failingTaskBackend) GetChecked(string) (tasks.Task, bool, error) {
	return tasks.Task{}, false, errors.New("redis unavailable")
}
func (failingTaskBackend) CreateChecked(string, map[string]any) (tasks.Task, error) {
	return tasks.Task{}, errors.New("redis unavailable")
}

func TestTaskStorageUnavailableReturns503(t *testing.T) {
	s := &Server{registry: failingTaskBackend{}}

	// GET 任务：存储不可用不能伪装成 404。
	req := httptest.NewRequest(http.MethodGet, "/api/internal/scanner/tasks/t1", nil)
	req.SetPathValue("id", "t1")
	rr := httptest.NewRecorder()
	s.handleGetTask(rr, req)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "任务存储不可用") {
		t.Fatalf("GET status=%d body=%s, want 503", rr.Code, rr.Body.String())
	}

	// POST 任务：创建状态失败必须返回 503。
	body := `{"business_task_id":"b1","output_prefix":"p1"}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/internal/scanner/tasks", strings.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	rr2 := httptest.NewRecorder()
	s.handleCreateTask(rr2, req2)
	if rr2.Code != http.StatusServiceUnavailable || !strings.Contains(rr2.Body.String(), "任务存储不可用") {
		t.Fatalf("POST status=%d body=%s, want 503", rr2.Code, rr2.Body.String())
	}
}
