// Package tasks implements the in-memory scan task registry for the internal
// scanner contract (/api/internal/scanner/tasks).
//
// 相比旧 Python 实现补齐了：有界容量 + TTL 淘汰；终态保护（取消/完成/失败后
// 不再被迟到回调覆盖）；进度单调不回退。
package tasks

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// 任务状态（与 Python routers/scanner.py 对外状态字一致）。
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// IsTerminal 返回状态是否终态。
func IsTerminal(status string) bool {
	return status == StatusCompleted || status == StatusFailed || status == StatusCancelled
}

// Result 是扫描任务成功结束时的结果摘要。
type Result struct {
	Summary          map[string]any
	ResultObjectKey  string
	ReportObjectKeys []string
}

// Task 是注册表中的任务视图（字段与 Python ScannerTaskStatusResponse 对齐）。
type Task struct {
	ScannerTaskID    string         `json:"scanner_task_id"`
	BusinessTaskID   string         `json:"business_task_id"`
	Status           string         `json:"status"`
	Progress         int            `json:"progress"`
	StageMessage     string         `json:"stage_message"`
	Error            string         `json:"error"`
	Summary          map[string]any `json:"summary"`
	ResultObjectKey  string         `json:"result_object_key"`
	ReportObjectKeys []string       `json:"report_object_keys"`
	CreatedAt        time.Time      `json:"-"`
	UpdatedAt        time.Time      `json:"-"`
	Request          map[string]any `json:"-"`
}

// Registry 是并发安全的任务注册表。
type Registry struct {
	mu    sync.Mutex
	tasks map[string]*Task
	ttl   time.Duration
	max   int
	now   func() time.Time
}

// NewRegistry 构造注册表；ttl<=0 时默认 24h，max<=0 时默认 1000。
func NewRegistry(ttl time.Duration, max int) *Registry {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if max <= 0 {
		max = 1000
	}
	return &Registry{
		tasks: make(map[string]*Task),
		ttl:   ttl,
		max:   max,
		now:   time.Now,
	}
}

// Create 创建排队中的任务并返回副本。
func (r *Registry) Create(businessTaskID string, request map[string]any) Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.evictLocked(now)
	id := newTaskID()
	t := &Task{
		ScannerTaskID:    id,
		BusinessTaskID:   businessTaskID,
		Status:           StatusQueued,
		Progress:         0,
		Summary:          map[string]any{},
		ReportObjectKeys: []string{},
		CreatedAt:        now,
		UpdatedAt:        now,
		Request:          copyMap(request),
	}
	r.tasks[id] = t
	// 超出上限：淘汰最旧（按 UpdatedAt）。
	for len(r.tasks) > r.max {
		r.evictOldestLocked()
	}
	return cloneTask(t)
}

// Get 返回任务副本。
func (r *Registry) Get(id string) (Task, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tasks[id]
	if !ok {
		return Task{}, false
	}
	return cloneTask(t), true
}

// MarkRunning 把任务置为 running（终态任务不受理，返回 false）。
func (r *Registry) MarkRunning(id string, progress int, stage string) (Task, bool) {
	return r.update(id, func(t *Task, now time.Time) bool {
		if IsTerminal(t.Status) {
			return false
		}
		t.Status = StatusRunning
		t.Progress = maxInt(t.Progress, clampProgress(progress))
		if stage != "" {
			t.StageMessage = stage
		}
		t.UpdatedAt = now
		return true
	})
}

// ReportProgress 上报进度（终态忽略；进度单调不回退；不改状态）。
func (r *Registry) ReportProgress(id string, progress int, stage string) (Task, bool) {
	return r.update(id, func(t *Task, now time.Time) bool {
		if IsTerminal(t.Status) {
			return false
		}
		p := clampProgress(progress)
		if p < t.Progress {
			p = t.Progress
		}
		t.Progress = p
		if stage != "" {
			t.StageMessage = stage
		}
		t.UpdatedAt = now
		return true
	})
}

// Complete 置为 completed；若任务已被取消/失败则忽略（返回 false，保持原终态）。
func (r *Registry) Complete(id string, res Result) (Task, bool) {
	return r.update(id, func(t *Task, now time.Time) bool {
		if IsTerminal(t.Status) {
			return false
		}
		t.Status = StatusCompleted
		t.Progress = 100
		t.Summary = copyMap(res.Summary)
		if t.Summary == nil {
			t.Summary = map[string]any{}
		}
		t.ResultObjectKey = res.ResultObjectKey
		if res.ReportObjectKeys == nil {
			t.ReportObjectKeys = []string{}
		} else {
			t.ReportObjectKeys = append([]string(nil), res.ReportObjectKeys...)
		}
		t.Error = ""
		t.StageMessage = "扫描完成"
		t.UpdatedAt = now
		return true
	})
}

// Fail 置为 failed；终态任务不受理。
func (r *Registry) Fail(id string, message string) (Task, bool) {
	return r.update(id, func(t *Task, now time.Time) bool {
		if IsTerminal(t.Status) {
			return false
		}
		t.Status = StatusFailed
		t.Progress = 100
		t.Error = message
		t.StageMessage = "扫描失败：" + message
		t.UpdatedAt = now
		return true
	})
}

// Cancel 取消任务。返回值依次为：当前任务副本、是否发生状态变更、任务是否存在。
// 终态任务：found=true、changed=false；任务不存在：found=false。
func (r *Registry) Cancel(id string) (Task, bool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tasks[id]
	if !ok {
		return Task{}, false, false
	}
	if IsTerminal(t.Status) {
		return cloneTask(t), false, true
	}
	t.Status = StatusCancelled
	t.StageMessage = "已取消"
	t.UpdatedAt = r.now()
	return cloneTask(t), true, true
}

// Len 返回当前条目数（测试/监控用）。
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.tasks)
}

func (r *Registry) update(id string, fn func(t *Task, now time.Time) bool) (Task, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tasks[id]
	if !ok {
		return Task{}, false
	}
	changed := fn(t, r.now())
	return cloneTask(t), changed
}

// evictLocked 清理超过 TTL 的条目（调用方持锁）。
func (r *Registry) evictLocked(now time.Time) {
	for id, t := range r.tasks {
		if now.Sub(t.UpdatedAt) > r.ttl {
			delete(r.tasks, id)
		}
	}
}

func (r *Registry) evictOldestLocked() {
	var oldestID string
	var oldest time.Time
	for id, t := range r.tasks {
		if oldestID == "" || t.UpdatedAt.Before(oldest) {
			oldestID, oldest = id, t.UpdatedAt
		}
	}
	if oldestID != "" {
		delete(r.tasks, oldestID)
	}
}

func newTaskID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		// 退化路径：时间戳（不应发生；保证不会返回空 id）。
		return hex.EncodeToString([]byte(time.Now().Format("20060102150405")))[:16]
	}
	return hex.EncodeToString(buf)
}

func cloneTask(t *Task) Task {
	out := *t
	out.Summary = copyMap(t.Summary)
	if out.Summary == nil {
		out.Summary = map[string]any{}
	}
	out.ReportObjectKeys = append([]string(nil), t.ReportObjectKeys...)
	if out.ReportObjectKeys == nil {
		out.ReportObjectKeys = []string{}
	}
	out.Request = copyMap(t.Request)
	return out
}

func copyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func clampProgress(p int) int {
	if p < 0 {
		return 0
	}
	if p > 100 {
		return 100
	}
	return p
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
