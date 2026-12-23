package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	redisTaskPrefix     = "opensca:go:task:"
	redisBusinessPrefix = "opensca:go:biz:"
	redisTaskIndexKey   = "opensca:go:task:index"
	redisTaskStream   = "opensca:go:scan:tasks"
	redisTaskGroup    = "opensca-go"
	redisLeasePrefix  = "opensca:go:lease:"
)

// QueueMessage 是 Stream 中的一条任务消息。
type QueueMessage struct {
	ID     string
	TaskID string
}

// RedisRegistry 用 Redis 保存任务状态，并用 Stream 消费组作为跨副本队列。
//
// 多个 opensca-go 副本共享同一份任务状态：任意副本都可创建/查询/取消任务，
// 消费组保证一条消息只被一个副本领取；副本崩溃后消息留在 PEL，由其他副本
// 在租约过期后自动认领（XAUTOCLAIM）。
type RedisRegistry struct {
	client       *redis.Client
	ttl          time.Duration
	max          int
	streamMaxLen int64
	now          func() time.Time
}

// NewRedisRegistry 构造 Redis 注册表；ttl<=0 默认 24h，max<=0 默认 1000。
func NewRedisRegistry(client *redis.Client, ttl time.Duration, max int) *RedisRegistry {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if max <= 0 {
		max = 1000
	}
	return &RedisRegistry{client: client, ttl: ttl, max: max, streamMaxLen: 10000, now: time.Now}
}

// SetStreamMaxLen 设置任务 Stream 的近似最大长度（<=0 表示不裁剪）。
func (r *RedisRegistry) SetStreamMaxLen(n int64) {
	if n > 0 {
		r.streamMaxLen = n
	}
}

// Ping 检查 Redis 连通性（供 /health 使用）。
func (r *RedisRegistry) Ping(ctx context.Context) error {
	return r.client.Ping(ctx).Err()
}

// RedisTaskStream 返回任务队列 Stream 名。
func RedisTaskStream() string { return redisTaskStream }

// EnsureGroup 创建消费组（stream 不存在时自动创建；已存在则忽略）。
func (r *RedisRegistry) EnsureGroup(ctx context.Context) error {
	err := r.client.XGroupCreateMkStream(ctx, redisTaskStream, redisTaskGroup, "0").Err()
	if err != nil && !isBusyGroup(err) {
		return fmt.Errorf("创建任务消费组失败: %w", err)
	}
	return nil
}

func isBusyGroup(err error) bool {
	return err != nil && (contains(err.Error(), "BUSYGROUP") || contains(err.Error(), "already exists"))
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

type redisTaskRecord struct {
	ScannerTaskID    string         `json:"scanner_task_id"`
	BusinessTaskID   string         `json:"business_task_id"`
	Status           string         `json:"status"`
	Progress         int            `json:"progress"`
	StageMessage     string         `json:"stage_message"`
	Error            string         `json:"error"`
	Summary          map[string]any `json:"summary"`
	ResultObjectKey  string         `json:"result_object_key"`
	ReportObjectKeys []string       `json:"report_object_keys"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
	Request          map[string]any `json:"request,omitempty"`
}

func encodeRedisTask(t *Task) ([]byte, error) {
	rec := redisTaskRecord{
		ScannerTaskID:    t.ScannerTaskID,
		BusinessTaskID:   t.BusinessTaskID,
		Status:           t.Status,
		Progress:         t.Progress,
		StageMessage:     t.StageMessage,
		Error:            t.Error,
		Summary:          t.Summary,
		ResultObjectKey:  t.ResultObjectKey,
		ReportObjectKeys: t.ReportObjectKeys,
		CreatedAt:        t.CreatedAt,
		UpdatedAt:        t.UpdatedAt,
		Request:          sanitizeRequestForStorage(t.Request),
	}
	return json.Marshal(rec)
}

func decodeRedisTask(raw []byte) (Task, error) {
	var rec redisTaskRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Task{}, err
	}
	return Task{
		ScannerTaskID:    rec.ScannerTaskID,
		BusinessTaskID:   rec.BusinessTaskID,
		Status:           rec.Status,
		Progress:         rec.Progress,
		StageMessage:     rec.StageMessage,
		Error:            rec.Error,
		Summary:          rec.Summary,
		ResultObjectKey:  rec.ResultObjectKey,
		ReportObjectKeys: rec.ReportObjectKeys,
		CreatedAt:        rec.CreatedAt,
		UpdatedAt:        rec.UpdatedAt,
		Request:          rec.Request,
	}, nil
}

func (r *RedisRegistry) taskKey(id string) string { return redisTaskPrefix + id }
func (r *RedisRegistry) businessKey(businessTaskID string) string {
	return redisBusinessPrefix + normalizeBusinessTaskID(businessTaskID)
}

// GetByBusinessTaskID 按幂等键查找已有任务（跨副本共享）。
func (r *RedisRegistry) GetByBusinessTaskID(businessTaskID string) (Task, bool) {
	key := normalizeBusinessTaskID(businessTaskID)
	if key == "" {
		return Task{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	id, err := r.client.Get(ctx, r.businessKey(key)).Result()
	if err != nil || id == "" {
		return Task{}, false
	}
	task, ok := r.Get(id)
	if !ok {
		_ = r.client.Del(ctx, r.businessKey(key)).Err()
		return Task{}, false
	}
	return task, true
}

// Create 创建任务并写入共享状态（入队由调用方显式调用 Enqueue）。
func (r *RedisRegistry) Create(businessTaskID string, request map[string]any) Task {
	t, err := r.CreateChecked(businessTaskID, request)
	if err != nil {
		log.Printf("tasks: redis save task failed: %v", err)
	}
	return t
}

// CreateChecked 与 Create 相同，但把 Redis 写入失败返回给调用方，供 HTTP 返回 503。
func (r *RedisRegistry) CreateChecked(businessTaskID string, request map[string]any) (Task, error) {
	if existing, ok := r.GetByBusinessTaskID(businessTaskID); ok {
		return existing, nil
	}
	now := r.now()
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
	raw, err := encodeRedisTask(t)
	if err != nil {
		return Task{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.client.Set(ctx, r.taskKey(id), raw, r.ttl).Err(); err != nil {
		return Task{}, err
	}
	if key := normalizeBusinessTaskID(businessTaskID); key != "" {
		_ = r.client.Set(ctx, r.businessKey(key), id, r.ttl).Err()
	}
	r.indexTask(ctx, t)
	return cloneTask(t), nil
}

func (r *RedisRegistry) indexTask(ctx context.Context, t *Task) {
	cutoff := float64(r.now().Add(-r.ttl).UnixNano())
	r.client.ZRemRangeByScore(ctx, redisTaskIndexKey, "-inf", fmt.Sprintf("%f", cutoff))
	r.client.ZAdd(ctx, redisTaskIndexKey, redis.Z{Score: float64(t.UpdatedAt.UnixNano()), Member: t.ScannerTaskID})
	// 有界容量：超出 max 时删除最旧任务。
	count, err := r.client.ZCard(ctx, redisTaskIndexKey).Result()
	if err != nil || count <= int64(r.max) {
		return
	}
	oldest, err := r.client.ZRange(ctx, redisTaskIndexKey, 0, count-int64(r.max)-1).Result()
	if err != nil {
		return
	}
	for _, id := range oldest {
		task, ok := r.Get(id)
		if !ok || !IsTerminal(task.Status) {
			// 只淘汰已完成/失败/取消的任务；queued/running 被删除会让 Spring 永久卡在排队/运行。
			continue
		}
		r.client.Del(ctx, r.taskKey(id))
		r.client.ZRem(ctx, redisTaskIndexKey, id)
	}
}

// createAndEnqueueScript 原子完成：写任务状态 + 索引 + 投递队列（Lua 在 Redis 内串行执行）。
// 原子完成：business_task_id 幂等检查 + 写任务状态 + 写幂等键 + 索引 + 投递队列。
// 不再对 Stream 使用 MAXLEN 裁剪：历史问题会把尚未消费的 queued 消息静默裁掉，
// 任务状态仍在 Redis 但 Spring 永远等不到回调；Stream 请由运维按已 ACK 消息归档清理。
var createAndEnqueueScript = redis.NewScript(`
local existing = redis.call('GET', KEYS[4])
if existing and existing ~= '' then
  return {0, existing}
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', tonumber(ARGV[2]))
redis.call('SET', KEYS[4], ARGV[4], 'PX', tonumber(ARGV[2]))
redis.call('ZADD', KEYS[3], tonumber(ARGV[3]), ARGV[4])
redis.call('XADD', KEYS[2], '*', 'task_id', ARGV[4])
return {1, ARGV[4]}
`)

// CreateAndEnqueueChecked 原子创建任务并投递 Stream，失败时不留下半成品任务。
func (r *RedisRegistry) CreateAndEnqueueChecked(businessTaskID string, request map[string]any) (Task, error) {
	if existing, ok := r.GetByBusinessTaskID(businessTaskID); ok {
		return existing, nil
	}
	now := r.now()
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
	raw, err := encodeRedisTask(t)
	if err != nil {
		return Task{}, err
	}
	ttlMs := r.ttl.Milliseconds()
	if ttlMs < 1000 {
		ttlMs = 1000
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	businessKey := normalizeBusinessTaskID(businessTaskID)
	if businessKey == "" {
		// 无幂等键的历史调用：仍原子创建并入队，但无法按业务键去重。
		businessKey = "__anonymous__:" + id
	}
	result, err := createAndEnqueueScript.Run(ctx, r.client,
		[]string{r.taskKey(id), redisTaskStream, redisTaskIndexKey, r.businessKey(businessKey)},
		string(raw), ttlMs, float64(t.UpdatedAt.UnixNano()), id,
	).Result()
	if err != nil {
		return Task{}, err
	}
	if values, ok := result.([]interface{}); ok && len(values) >= 2 {
		if created, _ := values[0].(int64); created == 0 {
			existingID := fmt.Sprint(values[1])
			if existing, found := r.Get(existingID); found {
				return existing, nil
			}
			// 幂等键指向已过期/被清理的任务：删除陈旧键后按新任务创建一次。
			_ = r.client.Del(ctx, r.businessKey(businessKey)).Err()
			return r.CreateAndEnqueueChecked(businessTaskID, request)
		}
	}
	// 索引裁剪/容量淘汰（失败不影响已原子完成的状态与入队，仅记录日志）。
	r.indexTask(ctx, t)
	return cloneTask(t), nil
}

// Get 读取共享任务状态；存储故障时按不存在处理（HTTP 路径使用 GetChecked 区分 503）。
func (r *RedisRegistry) Get(id string) (Task, bool) {
	t, ok, err := r.GetChecked(id)
	if err != nil {
		log.Printf("tasks: redis get task %s failed: %v", id, err)
		return Task{}, false
	}
	return t, ok
}

// GetChecked 读取共享任务状态；err 非空表示 Redis 不可用/数据损坏，区别于任务不存在。
func (r *RedisRegistry) GetChecked(id string) (Task, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := r.client.Get(ctx, r.taskKey(id)).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return Task{}, false, nil
		}
		return Task{}, false, err
	}
	t, err := decodeRedisTask(raw)
	if err != nil {
		return Task{}, false, err
	}
	return t, true, nil
}

func (r *RedisRegistry) MarkRunning(id string, progress int, stage string) (Task, bool) {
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

func (r *RedisRegistry) ReportProgress(id string, progress int, stage string) (Task, bool) {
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

func (r *RedisRegistry) Complete(id string, res Result) (Task, bool) {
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

func (r *RedisRegistry) Fail(id string, message string) (Task, bool) {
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

func (r *RedisRegistry) Cancel(id string) (Task, bool, bool) {
	var out Task
	changed := false
	found := false
	err := r.watchUpdate(id, func(t *Task, now time.Time) bool {
		found = true
		if IsTerminal(t.Status) {
			out = cloneTask(t)
			return false
		}
		t.Status = StatusCancelled
		t.StageMessage = "已取消"
		t.UpdatedAt = now
		changed = true
		out = cloneTask(t)
		return true
	})
	if err != nil {
		return Task{}, false, false
	}
	return out, changed, found
}

func (r *RedisRegistry) update(id string, fn func(t *Task, now time.Time) bool) (Task, bool) {
	var out Task
	changed := false
	err := r.watchUpdate(id, func(t *Task, now time.Time) bool {
		changed = fn(t, now)
		out = cloneTask(t)
		return changed
	})
	if err != nil {
		return Task{}, false
	}
	return out, changed
}

var errRedisTaskNotFound = errors.New("task not found")

func (r *RedisRegistry) watchUpdate(id string, fn func(t *Task, now time.Time) bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	key := r.taskKey(id)
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*5) * time.Millisecond):
			}
		}
		err := r.client.Watch(ctx, func(tx *redis.Tx) error {
			raw, err := tx.Get(ctx, key).Bytes()
			if err != nil {
				if errors.Is(err, redis.Nil) {
					return errRedisTaskNotFound
				}
				return err
			}
			t, err := decodeRedisTask(raw)
			if err != nil {
				return err
			}
			changed := fn(&t, r.now())
			if !changed {
				return nil
			}
			encoded, err := encodeRedisTask(&t)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, encoded, r.ttl)
				pipe.ZAdd(ctx, redisTaskIndexKey, redis.Z{Score: float64(t.UpdatedAt.UnixNano()), Member: id})
				return nil
			})
			return err
		}, key)
		if err == nil || errors.Is(err, errRedisTaskNotFound) {
			return err
		}
		if errors.Is(err, redis.TxFailedErr) {
			lastErr = err
			continue
		}
		return err
	}
	if lastErr == nil {
		lastErr = redis.TxFailedErr
	}
	return lastErr
}

// Close 关闭 Redis 客户端。
func (r *RedisRegistry) Close() error { return r.client.Close() }

// Enqueue 把已落库任务投递到 Stream（用于创建流程及补偿）。
func (r *RedisRegistry) Enqueue(ctx context.Context, taskID string) error {
	args := &redis.XAddArgs{
		Stream: redisTaskStream,
		Values: map[string]any{"task_id": taskID},
	}
	// 不设置 MAXLEN：任何裁剪都可能丢失尚未消费的 queued 消息；
	// 归档由运维在 ACK 后按需执行。
	return r.client.XAdd(ctx, args).Err()
}

// ReadGroup 阻塞读取一条新消息；无消息时返回 ok=false, err=nil。
func (r *RedisRegistry) ReadGroup(ctx context.Context, consumer string, block time.Duration) (QueueMessage, bool, error) {
	streams, err := r.client.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    redisTaskGroup,
		Consumer: consumer,
		Streams:  []string{redisTaskStream, ">"},
		Count:    1,
		Block:    block,
	}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) || errors.Is(err, context.DeadlineExceeded) {
			return QueueMessage{}, false, nil
		}
		return QueueMessage{}, false, err
	}
	for _, st := range streams {
		for _, m := range st.Messages {
			if tid, ok := messageTaskID(m); ok {
				return QueueMessage{ID: m.ID, TaskID: tid}, true, nil
			}
			_ = r.Ack(ctx, m.ID)
		}
	}
	return QueueMessage{}, false, nil
}

func messageTaskID(m redis.XMessage) (string, bool) {
	v, ok := m.Values["task_id"]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok && s != ""
}

// AutoClaim 认领空闲超过 minIdle 的 PEL 消息（用于副本崩溃后的任务恢复）。
func (r *RedisRegistry) AutoClaim(ctx context.Context, consumer string, minIdle time.Duration) ([]QueueMessage, error) {
	msgs, _, err := r.client.XAutoClaim(ctx, &redis.XAutoClaimArgs{
		Stream:   redisTaskStream,
		Group:    redisTaskGroup,
		Consumer: consumer,
		MinIdle:  minIdle,
		Start:    "0-0",
		Count:    20,
	}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]QueueMessage, 0, len(msgs))
	for _, m := range msgs {
		if tid, ok := messageTaskID(m); ok {
			out = append(out, QueueMessage{ID: m.ID, TaskID: tid})
		} else {
			_ = r.Ack(ctx, m.ID)
		}
	}
	return out, nil
}

// Ack 确认消息。
func (r *RedisRegistry) Ack(ctx context.Context, msgID string) error {
	return r.client.XAck(ctx, redisTaskStream, redisTaskGroup, msgID).Err()
}

// AcquireLease 为正在执行的任务加租约（SetNX，防止多个副本同时接管同一任务）。
func (r *RedisRegistry) AcquireLease(ctx context.Context, taskID, consumer string, ttl time.Duration) (bool, error) {
	return r.client.SetNX(ctx, redisLeasePrefix+taskID, consumer, ttl).Result()
}

// RefreshLease 续租（返回 false 表示租约已被其他副本接管）。
func (r *RedisRegistry) RefreshLease(ctx context.Context, taskID, consumer string, ttl time.Duration) (bool, error) {
	ok, err := r.client.Eval(ctx, `
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("PEXPIRE", KEYS[1], ARGV[2])
end
return 0`, []string{redisLeasePrefix + taskID}, consumer, ttl.Milliseconds()).Int()
	return ok == 1, err
}

// ReleaseLease 释放租约（仅当持有者匹配）。
func (r *RedisRegistry) ReleaseLease(ctx context.Context, taskID, consumer string) {
	_, _ = r.client.Eval(ctx, `
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0`, []string{redisLeasePrefix + taskID}, consumer).Result()
}

// LeaseHeld 返回任务是否仍被某个活跃副本持有。
func (r *RedisRegistry) LeaseHeld(ctx context.Context, taskID string) bool {
	n, err := r.client.Exists(ctx, redisLeasePrefix+taskID).Result()
	return err == nil && n > 0
}
