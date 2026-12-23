// Package tasks implements the in-memory scan task registry for the internal
// scanner contract (/api/internal/scanner/tasks).
//
// 相比旧 Python 实现补齐了：有界容量 + TTL 淘汰；终态保护（取消/完成/失败后
// 不再被迟到回调覆盖）；进度单调不回退。
package tasks

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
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
//
// 可选 SQLite 持久化（store 非空）：每次状态变更落盘；重启时 NewRegistryWithStore
// 加载未完成任务并重新入队（ResumableIDs），避免容器重启丢失在途任务。
type Registry struct {
	mu         sync.Mutex
	tasks      map[string]*Task
	byBusiness map[string]string
	ttl        time.Duration
	max       int
	now       func() time.Time
	store     *Store
	resumable []string
}

// NewRegistry 构造纯内存注册表；ttl<=0 时默认 24h，max<=0 时默认 1000。
func NewRegistry(ttl time.Duration, max int) *Registry {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if max <= 0 {
		max = 1000
	}
	return &Registry{
		tasks:      make(map[string]*Task),
		byBusiness: make(map[string]string),
		ttl:        ttl,
		max:        max,
		now:        time.Now,
	}
}

// NewRegistryWithStore 构造带 SQLite 持久化的注册表：
//   - 加载库中未过期任务；
//   - 上次进程退出时仍为 queued/running 的任务重置为 queued（服务重启恢复执行）；
//   - ResumableIDs 返回需要重新入队的任务 ID（调用方启动后逐个 execute）。
func NewRegistryWithStore(store *Store, ttl time.Duration, max int) (*Registry, error) {
	if store == nil {
		return nil, fmt.Errorf("任务持久化 store 不能为空")
	}
	r := NewRegistry(ttl, max)
	r.store = store
	persisted, err := store.LoadAll()
	if err != nil {
		return nil, err
	}
	now := r.now()
	for _, t := range persisted {
		if t.UpdatedAt.IsZero() {
			t.UpdatedAt = now
		}
		if t.CreatedAt.IsZero() {
			t.CreatedAt = t.UpdatedAt
		}
		if now.Sub(t.UpdatedAt) > r.ttl {
			// 已超过保留期：与内存注册表 TTL 淘汰口径一致，直接清理。
			_ = store.Delete(t.ScannerTaskID)
			continue
		}
		if !IsTerminal(t.Status) {
			// 上次进程退出时未完成（queued/running）：重置为 queued 并重新入队。
			// Go 扫描 Runner 对同一请求可安全重跑（产物覆盖上传；Spring 入库按任务/项目去重）。
			t.Status = StatusQueued
			t.Progress = 0
			t.StageMessage = "服务重启，任务重新排队"
			// 清空上次未完成执行可能残留的终态字段，避免恢复期间对外暴露旧摘要/错误
			t.Error = ""
			t.Summary = map[string]any{}
			t.ResultObjectKey = ""
			t.ReportObjectKeys = []string{}
			t.UpdatedAt = now
			if err := store.Save(t); err != nil {
				log.Printf("任务持久化失败（重启恢复，task=%s）: %v", t.ScannerTaskID, err)
			}
			r.resumable = append(r.resumable, t.ScannerTaskID)
		}
		r.tasks[t.ScannerTaskID] = t
		if businessKey := normalizeBusinessTaskID(t.BusinessTaskID); businessKey != "" {
			r.byBusiness[businessKey] = t.ScannerTaskID
		}
	}
	return r, nil
}

// Close 关闭注册表持有的持久化存储（纯内存注册表为空操作）。
func (r *Registry) Close() error {
	if r == nil || r.store == nil {
		return nil
	}
	return r.store.Close()
}

// PrepareResume 在重启恢复执行前原地修改任务（不改变状态），用于回填被落盘脱敏的凭据。
// 修改只在内存生效；后续 persistLocked 仍会由 Store 清空凭据，不把密钥写回 SQLite。
func (r *Registry) PrepareResume(id string, mutate func(*Task)) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tasks[id]
	if !ok {
		return false
	}
	if mutate != nil {
		mutate(t)
	}
	return true
}

// ResumableIDs 返回启动时需要重新入队执行的任务 ID（仅 NewRegistryWithStore 加载时填充）。
func (r *Registry) ResumableIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.resumable...)
}

// persistLocked 将任务写入持久化存储；调用方持锁。失败只记日志（不阻断内存状态更新）。
func (r *Registry) persistLocked(t *Task) {
	if r.store == nil || t == nil {
		return
	}
	if err := r.store.Save(t); err != nil {
		log.Printf("任务持久化失败（task=%s）: %v", t.ScannerTaskID, err)
	}
}

func (r *Registry) deletePersistedLocked(id string) {
	if r.store == nil || id == "" {
		return
	}
	if err := r.store.Delete(id); err != nil {
		log.Printf("任务持久化删除失败（task=%s）: %v", id, err)
	}
}

// Create 创建排队中的任务并返回副本。
func (r *Registry) Create(businessTaskID string, request map[string]any) Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.evictLocked(now)
	if businessKey := normalizeBusinessTaskID(businessTaskID); businessKey != "" {
		if existingID, ok := r.byBusiness[businessKey]; ok {
			if existing, exists := r.tasks[existingID]; exists {
				return cloneTask(existing)
			}
			delete(r.byBusiness, businessKey)
		}
	}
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
	if businessKey := normalizeBusinessTaskID(businessTaskID); businessKey != "" {
		r.byBusiness[businessKey] = id
	}
	// 超出上限：只淘汰已终态的最旧任务；queued/running 不可被容量淘汰，
	// 否则调用方会永久等待一个被静默删除的任务。
	for len(r.tasks) > r.max {
		if !r.evictOldestLocked() {
			break
		}
	}
	r.persistLocked(t)
	return cloneTask(t)
}

// GetByBusinessTaskID 按 Spring 侧幂等键查找已存在的任务。
func (r *Registry) GetByBusinessTaskID(businessTaskID string) (Task, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := normalizeBusinessTaskID(businessTaskID)
	if key == "" {
		return Task{}, false
	}
	id, ok := r.byBusiness[key]
	if !ok {
		return Task{}, false
	}
	t, exists := r.tasks[id]
	if !exists {
		delete(r.byBusiness, key)
		return Task{}, false
	}
	return cloneTask(t), true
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
	r.persistLocked(t)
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
	if changed {
		r.persistLocked(t)
	}
	return cloneTask(t), changed
}

// evictLocked 清理超过 TTL 的条目（调用方持锁）。
func (r *Registry) evictLocked(now time.Time) {
	for id, t := range r.tasks {
		if now.Sub(t.UpdatedAt) > r.ttl {
			delete(r.tasks, id)
			if key := normalizeBusinessTaskID(t.BusinessTaskID); key != "" {
				delete(r.byBusiness, key)
			}
			r.deletePersistedLocked(id)
		}
	}
}

func (r *Registry) evictOldestLocked() bool {
	var oldestID string
	var oldest time.Time
	for id, t := range r.tasks {
		if !IsTerminal(t.Status) {
			continue
		}
		if oldestID == "" || t.UpdatedAt.Before(oldest) {
			oldestID, oldest = id, t.UpdatedAt
		}
	}
	if oldestID == "" {
		return false
	}
	if t := r.tasks[oldestID]; t != nil {
		if key := normalizeBusinessTaskID(t.BusinessTaskID); key != "" {
			delete(r.byBusiness, key)
		}
	}
	delete(r.tasks, oldestID)
	r.deletePersistedLocked(oldestID)
	return true
}

func normalizeBusinessTaskID(businessTaskID string) string {
	return strings.TrimSpace(businessTaskID)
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
