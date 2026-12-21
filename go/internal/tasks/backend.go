package tasks

// Backend 是扫描任务注册表的统一接口。
//
// 本地模式由 *Registry 实现（内存 + 可选 SQLite 持久化）；多副本模式由
// *RedisRegistry 实现（Redis 共享状态 + Stream 队列）。
type Backend interface {
	Create(businessTaskID string, request map[string]any) Task
	Get(id string) (Task, bool)
	MarkRunning(id string, progress int, stage string) (Task, bool)
	ReportProgress(id string, progress int, stage string) (Task, bool)
	Complete(id string, res Result) (Task, bool)
	Fail(id string, message string) (Task, bool)
	Cancel(id string) (Task, bool, bool)
	Close() error
}
