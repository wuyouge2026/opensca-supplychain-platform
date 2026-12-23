// Package httpapi implements the opensca-go HTTP surface:
//
//   - /health（公开）
//   - /api/internal/scanner/{health,capabilities,tasks...}（内部凭据）
//   - /api/internal/system/config（内部凭据）
//   - /api/system/config（内部凭据；PUT 需管理员角色，兼容 Spring 的 AI 配置读写）
//   - /api/internal/{report,reports,checklist}/** 反代 opensca-doc
//   - /api/internal/{ai,copilot,models}/** 反代 opensca-ai
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"opensca/go/internal/auth"
	"opensca/go/internal/config"
	"opensca/go/internal/configstore"
	"opensca/go/internal/engine"
	"opensca/go/internal/guard"
	leaderpkg "opensca/go/internal/leader"
	"opensca/go/internal/registrycfg"
	"opensca/go/internal/scanjob"
	"opensca/go/internal/tasks"

	"github.com/redis/go-redis/v9"
)

const maxRequestBody = 8 << 20 // 8MB

// Server 聚合 HTTP 路由与依赖。
type Server struct {
	cfg             config.Config
	tokens          *auth.InternalTokenChecker
	registry        tasks.Backend
	redisTasks      *tasks.RedisRegistry
	bgCancel        context.CancelFunc
	store           *configstore.Store
	registryConfigs *registrycfg.Store
	leader          *leaderpkg.Lease
	runner          scanjob.Runner
	client          *http.Client
	mux             *http.ServeMux
	cancels         sync.Map // taskID -> context.CancelFunc
}

// New 构造 Server。runner 为 nil 时使用 UnavailableRunner（如实失败）。
func New(cfg config.Config, runner scanjob.Runner) (*Server, error) {
	if runner == nil {
		runner = scanjob.UnavailableRunner{}
	}
	store, err := configstore.New(cfg.ConfigFile)
	if err != nil {
		return nil, fmt.Errorf("加载系统配置失败: %w", err)
	}
	registryConfigs, err := registrycfg.New("")
	if err != nil {
		return nil, err
	}
	schedulerLease, err := leaderpkg.New(cfg.RedisURL)
	if err != nil {
		return nil, err
	}
	// 任务注册表：
	//   - OPENSCA_GO_REDIS_URL 非空：多副本模式（Redis 共享状态 + Stream 消费组队列）；
	//   - 否则 OPENSCA_GO_TASK_DB 非空：SQLite 持久化（单副本，重启后恢复）；
	//   - 否则纯内存（单副本，重启丢失）。
	var (
		registry   tasks.Backend
		redisTasks *tasks.RedisRegistry
		localReg   *tasks.Registry
	)
	if strings.TrimSpace(cfg.RedisURL) != "" {
		opts, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			return nil, fmt.Errorf("解析 OPENSCA_GO_REDIS_URL 失败: %w", err)
		}
		rr := tasks.NewRedisRegistry(redis.NewClient(opts), cfg.TaskTTL, cfg.MaxTasks)
		if cfg.RedisStreamMaxLen > 0 {
			rr.SetStreamMaxLen(cfg.RedisStreamMaxLen)
		}
		groupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = rr.EnsureGroup(groupCtx)
		cancel()
		if err != nil {
			_ = rr.Close()
			return nil, err
		}
		registry, redisTasks = rr, rr
	} else if strings.TrimSpace(cfg.TaskDB) != "" {
		taskStore, err := tasks.OpenStore(cfg.TaskDB)
		if err != nil {
			return nil, fmt.Errorf("打开任务持久化库失败: %w", err)
		}
		localReg, err = tasks.NewRegistryWithStore(taskStore, cfg.TaskTTL, cfg.MaxTasks)
		if err != nil {
			return nil, fmt.Errorf("加载任务持久化库失败: %w", err)
		}
		registry = localReg
	} else {
		localReg = tasks.NewRegistry(cfg.TaskTTL, cfg.MaxTasks)
		registry = localReg
	}
	s := &Server{
		cfg:             cfg,
		tokens:          auth.NewInternalTokenChecker(cfg.InternalToken, cfg.InternalTokenPrevious),
		registry:        registry,
		redisTasks:      redisTasks,
		store:           store,
		registryConfigs: registryConfigs,
		leader:          schedulerLease,
		runner:          runner,
		client:          &http.Client{Timeout: cfg.CallbackTimeout},
		mux:             http.NewServeMux(),
	}
	if s.client.Timeout <= 0 {
		s.client.Timeout = 30 * time.Second
	}
	s.registerRoutes()
	if localReg != nil {
		// 重启恢复：把上次进程退出时未完成的任务重新入队执行。
		// 任务库落盘时已脱敏（llm_api_key 等为空），恢复时从 Go 配置单一事实源回填凭据。
		for _, id := range localReg.ResumableIDs() {
			systemConfig := s.store.Get()
			localReg.PrepareResume(id, func(t *tasks.Task) { hydrateResumedRequest(t, systemConfig) })
			go s.executeTask(id)
		}
	}
	if s.redisTasks != nil {
		s.startRedisWorkers()
	}
	return s, nil
}

// Handler 返回根 http.Handler。
func (s *Server) Handler() http.Handler {
	return s.mux
}

// Registry 暴露注册表给测试（只读用法）。
func (s *Server) Registry() tasks.Backend { return s.registry }

// Close 释放 Server 持有的持久化资源（任务库/Redis 连接/后台消费协程）。
func (s *Server) Close() error {
	if s.bgCancel != nil {
		s.bgCancel()
	}
	if s.leader != nil {
		_ = s.leader.Close()
	}
	return s.registry.Close()
}

// acquireOperationLock 为手工触发类长任务获取跨副本互斥锁（如 intel/rulehub 手动触发）。
// 返回 release 函数；Redis 不可用返回 503，已有副本执行返回 409。
func (s *Server) acquireOperationLock(w http.ResponseWriter, r *http.Request, name string, ttl time.Duration) (func(), bool) {
	if s.leader == nil {
		return func() {}, true
	}
	ok, err := s.leader.TryAcquire(r.Context(), name, ttl)
	if err != nil {
		log.Printf("tasks: 获取操作锁失败 %s: %v", name, err)
		writeError(w, http.StatusServiceUnavailable, "操作锁服务不可用，请稍后重试")
		return nil, false
	}
	if !ok {
		writeError(w, http.StatusConflict, "已有相同任务在运行，请稍候")
		return nil, false
	}
	return func() {
		relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer relCancel()
		s.leader.Release(relCtx, name)
	}, true
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /health", s.handleHealth)
	// Phase 3d：从 legacy api 迁入的高频只读业务端点（compliance/license/intel/rulehub）。
	s.registerLegacyMigratedRoutes()
	s.registerBinaryRoutes()
	s.registerRegistryRoutes()

	// 内部扫描任务契约（与 Python /api/internal/scanner/** 对齐）
	s.mux.Handle("GET /api/internal/scanner/health", s.requireInternal(http.HandlerFunc(s.handleCapabilities)))
	s.mux.Handle("GET /api/internal/scanner/capabilities", s.requireInternal(http.HandlerFunc(s.handleCapabilities)))
	s.mux.Handle("POST /api/internal/scanner/tasks", s.requireInternal(http.HandlerFunc(s.handleCreateTask)))
	s.mux.Handle("GET /api/internal/scanner/tasks/{id}", s.requireInternal(http.HandlerFunc(s.handleGetTask)))
	s.mux.Handle("POST /api/internal/scanner/tasks/{id}/cancel", s.requireInternal(http.HandlerFunc(s.handleCancelTask)))

	// 系统配置
	s.mux.Handle("GET /api/internal/system/config", s.requireInternal(http.HandlerFunc(s.handleConfigGet)))
	s.mux.Handle("GET /api/system/config", s.requireInternal(http.HandlerFunc(s.handleConfigGet)))
	s.mux.Handle("PUT /api/system/config", s.requireInternal(http.HandlerFunc(s.handleConfigPut)))

	// sidecar 反代：路由前缀归属单一事实源（与迁移设计 §4.5 对齐）
	sidecars := []struct {
		prefix string
		target string
	}{
		{"/api/internal/report/", s.cfg.DocURL},
		{"/api/internal/reports/", s.cfg.DocURL},
		{"/api/internal/checklist/", s.cfg.DocURL},
		{"/api/internal/ai/", s.cfg.AIURL},
		{"/api/internal/copilot/", s.cfg.AIURL},
		{"/api/internal/models/", s.cfg.AIURL},
	}
	for _, item := range sidecars {
		proxy, err := newSidecarProxy(item.target, s.cfg.InternalToken)
		if err != nil {
			// 配置非法属于启动错误：fail-fast，避免运行期把请求路由错。
			panic(fmt.Sprintf("sidecar 路由配置非法 (%s): %v", item.prefix, err))
		}
		s.mux.Handle(item.prefix, s.requireInternal(proxy))
	}

	// 旧 Python AI 路由保持禁用（全局 AI 关闭；内部 AI 统一走 /api/internal/ai/*）。
	// 其余未注册的 /api/** 由 ServeMux 返回 404（旧 api 已删除，不再有 legacy 反代）。
	s.mux.Handle("/api/ai", http.HandlerFunc(rejectLegacyAI))
	s.mux.Handle("/api/ai/", http.HandlerFunc(rejectLegacyAI))
}

func rejectLegacyAI(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusForbidden, "legacy AI 路由已禁用（全局 AI 关闭；内部 AI 请使用 /api/internal/ai/*）")
}

func (s *Server) requireInternal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := s.tokens.Validate(r.Header.Get("X-Internal-Token"))
		if err != nil {
			if errors.Is(err, auth.ErrNotConfigured) {
				writeError(w, http.StatusServiceUnavailable, "内部接口未启用：请配置 OPENSCA_INTERNAL_TOKEN")
				return
			}
			writeError(w, http.StatusUnauthorized, "内部调用凭据无效")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	deps := map[string]any{}
	healthy := true
	if s.redisTasks != nil {
		pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		err := s.redisTasks.Ping(pingCtx)
		cancel()
		if err != nil {
			deps["redis"] = "unavailable"
			healthy = false
		} else {
			deps["redis"] = "ok"
		}
	}
	if s.cfg.HealthCheckDeps {
		probe := func(name, baseURL, path string) {
			base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
			if base == "" {
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
			if err == nil {
				client := &http.Client{Timeout: 1500 * time.Millisecond}
				var resp *http.Response
				resp, err = client.Do(req)
				if err == nil {
					_ = resp.Body.Close()
					if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						err = nil
					} else {
						err = fmt.Errorf("HTTP %d", resp.StatusCode)
					}
				}
			}
			if err != nil {
				deps[name] = "unavailable: " + err.Error()
				healthy = false
			} else {
				deps[name] = "ok"
			}
		}
		probe("opensca-doc", s.cfg.DocURL, "/api/health")
		probe("opensca-ai", s.cfg.AIURL, "/api/health")
		if minio := strings.TrimSpace(os.Getenv("MINIO_ENDPOINT")); minio != "" {
			probe("minio", minio, "/minio/health/live")
		}
	}
	status := http.StatusOK
	label := "ok"
	if !healthy {
		status = http.StatusServiceUnavailable
		label = "degraded"
	}
	payload := map[string]any{
		"status":  label,
		"version": s.cfg.Version,
		"service": "opensca-go",
	}
	if len(deps) > 0 {
		payload["dependencies"] = deps
		if !healthy {
			if v, ok := deps["redis"]; ok && v == "unavailable" {
				payload["redis"] = "unavailable"
			}
		}
	}
	writeJSON(w, status, payload)
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":                     "opensca-go",
		"version":                  s.cfg.Version,
		"supports_minio":           true,
		"supports_local_artifacts": true,
		"supported_formats":        []string{"json", "html", "pdf", "cyclonedx"},
		"supported_engines":        engine.CapabilitiesSupportedEngines,
	})
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	body, err := readJSONObject(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	businessTaskID := stringValue(body["business_task_id"])
	if businessTaskID == "" {
		writeError(w, http.StatusBadRequest, "business_task_id 不能为空")
		return
	}
	if strings.TrimSpace(stringValue(body["output_prefix"])) == "" {
		writeError(w, http.StatusBadRequest, "output_prefix 不能为空")
		return
	}
	if callbackURL := stringValue(body["callback_url"]); callbackURL != "" {
		if err := guard.ValidateOutboundURL(callbackURL, s.cfg.AllowedOutboundHosts, "扫描回调地址"); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if raw, exists := body["enabled_engines"]; exists && raw != nil {
		names, ok := stringSlice(raw)
		if !ok {
			writeError(w, http.StatusBadRequest, "enabled_engines 必须为字符串数组")
			return
		}
		if _, err := engine.Normalize(names); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// business_task_id 是 Spring 创建任务的幂等键：重复/超时重试必须返回已有任务，
	// 不能重复执行扫描或重发入队。
	if lookup, ok := s.registry.(businessTaskLookup); ok {
		if existing, found := lookup.GetByBusinessTaskID(businessTaskID); found {
			writeJSON(w, http.StatusOK, map[string]any{
				"business_task_id": existing.BusinessTaskID,
				"scanner_task_id":  existing.ScannerTaskID,
				"status":           existing.Status,
				"message":          "任务已存在（幂等返回）",
				"queue_position":   1,
			})
			return
		}
	}

	var task tasks.Task
	enqueued := false
	if creator, ok := s.registry.(taskCreatorEnqueuer); ok {
		// Redis 多副本：状态写入 + 入队由 Lua 原子完成，失败不留下 queued 残留任务。
		task, err = creator.CreateAndEnqueueChecked(businessTaskID, body)
		enqueued = true
	} else {
		task, err = s.createTaskChecked(businessTaskID, body)
	}
	if err != nil {
		log.Printf("tasks: create failed: %v", err)
		writeError(w, http.StatusServiceUnavailable, "任务存储不可用，请稍后重试")
		return
	}
	if s.redisTasks != nil {
		if !enqueued {
			// 接口兼容路径：非原子创建后才入队；失败时标记 failed，避免永久 queued。
			enqueueCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			err := s.redisTasks.Enqueue(enqueueCtx, task.ScannerTaskID)
			cancel()
			if err != nil {
				s.registry.Fail(task.ScannerTaskID, "任务入队失败: "+err.Error())
				log.Printf("tasks: enqueue %s failed: %v", task.ScannerTaskID, err)
				writeError(w, http.StatusServiceUnavailable, "任务入队失败，请稍后重试")
				return
			}
		}
	} else {
		go s.executeTask(task.ScannerTaskID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"business_task_id": task.BusinessTaskID,
		"scanner_task_id":  task.ScannerTaskID,
		"status":           task.Status,
		"message":          "任务已接收",
		"queue_position":   1,
	})
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	task, ok, err := s.getTaskChecked(id)
	if err != nil {
		log.Printf("tasks: get %s failed: %v", id, err)
		writeError(w, http.StatusServiceUnavailable, "任务存储不可用，请稍后重试")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "任务不存在: "+id)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"business_task_id":   task.BusinessTaskID,
		"scanner_task_id":    task.ScannerTaskID,
		"status":             task.Status,
		"progress":           task.Progress,
		"stage_message":      task.StageMessage,
		"error":              task.Error,
		"result_object_key":  task.ResultObjectKey,
		"report_object_keys": task.ReportObjectKeys,
		"summary":            task.Summary,
	})
}

func (s *Server) handleCancelTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	task, ok, err := s.getTaskChecked(id)
	if err != nil {
		log.Printf("tasks: get %s failed: %v", id, err)
		writeError(w, http.StatusServiceUnavailable, "任务存储不可用，请稍后重试")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "任务不存在: "+id)
		return
	}
	if tasks.IsTerminal(task.Status) {
		writeJSON(w, http.StatusOK, map[string]any{"status": task.Status, "message": "任务已结束"})
		return
	}
	updated, changed, _ := s.registry.Cancel(id)
	if changed {
		if cancel, ok := s.cancels.Load(id); ok {
			if fn, ok := cancel.(context.CancelFunc); ok {
				fn()
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          updated.Status,
		"scanner_task_id": updated.ScannerTaskID,
	})
}

func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Get())
}

func (s *Server) handleConfigPut(w http.ResponseWriter, r *http.Request) {
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-OpenSCA-Actor-Role")))
	if role != "admin" && role != "administrator" {
		writeError(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	patch, err := readJSONObject(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.store.Merge(patch)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存系统配置失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "config": updated})
}

type businessTaskLookup interface {
	GetByBusinessTaskID(businessTaskID string) (tasks.Task, bool)
}

type taskGetterWithError interface {
	GetChecked(id string) (tasks.Task, bool, error)
}

type taskCreatorWithError interface {
	CreateChecked(businessTaskID string, request map[string]any) (tasks.Task, error)
}

type taskCreatorEnqueuer interface {
	CreateAndEnqueueChecked(businessTaskID string, request map[string]any) (tasks.Task, error)
}

func (s *Server) getTaskChecked(id string) (tasks.Task, bool, error) {
	if getter, ok := s.registry.(taskGetterWithError); ok {
		return getter.GetChecked(id)
	}
	t, found := s.registry.Get(id)
	return t, found, nil
}

func (s *Server) createTaskChecked(businessTaskID string, request map[string]any) (tasks.Task, error) {
	if creator, ok := s.registry.(taskCreatorWithError); ok {
		return creator.CreateChecked(businessTaskID, request)
	}
	return s.registry.Create(businessTaskID, request), nil
}

// executeTask 是单个任务的生命周期编排：running → Runner → completed/failed；
// 终态（含并发取消）只上报一次终态回调。
func (s *Server) executeTask(taskID string) {
	task, ok := s.registry.Get(taskID)
	if !ok {
		return
	}
	// 深拷贝请求：脱敏存储的任务在恢复/多副本执行时从配置单一事实源回填凭据，
	// 不能直接修改注册表里的原 map。
	if task.Request != nil {
		cp := make(map[string]any, len(task.Request))
		for k, v := range task.Request {
			cp[k] = v
		}
		task.Request = cp
	}
	hydrateResumedRequest(&task, s.store.Get())
	request := task.Request
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.TaskTimeout)
	defer cancel()
	s.cancels.Store(taskID, cancel)
	defer s.cancels.Delete(taskID)
	if s.redisTasks != nil {
		// 取消可能落在其他副本：本副本执行期间轮询共享状态，发现 cancelled 则终止 Runner。
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if cur, ok := s.registry.Get(taskID); ok && cur.Status == tasks.StatusCancelled {
						cancel()
						return
					}
				}
			}
		}()
	}
	// 排队阶段可能已被取消：此时注册表已是终态，不再启动 Runner（也不发回调）。
	if cur, ok := s.registry.Get(taskID); ok && tasks.IsTerminal(cur.Status) {
		return
	}

	// 同任务回调串行发送（单 goroutine + 有界队列）：避免 Python 版“每进度新建线程”。
	events := make(chan tasks.Task, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range events {
			s.notifyCallback(ev)
		}
	}()
	emitProgress := func(t tasks.Task) {
		select {
		case events <- t:
		default: // 队列满：进度事件可丢弃（终态事件必发）
		}
	}

	if updated, ok := s.registry.MarkRunning(taskID, 10, "任务已受理，正在准备扫描环境…"); ok {
		// 开局 RUNNING 心跳（与 Python D5/D1 一致）
		events <- updated
	}
	progress := func(percent int, message string) {
		if updated, ok := s.registry.ReportProgress(taskID, percent, message); ok {
			emitProgress(updated)
		}
	}
	res, err := s.runner.Run(ctx, request, progress)
	if err != nil {
		s.registry.Fail(taskID, err.Error())
	} else {
		s.registry.Complete(taskID, tasks.Result{
			Summary:          res.Summary,
			ResultObjectKey:  res.ResultObjectKey,
			ReportObjectKeys: res.ReportObjectKeys,
		})
	}
	if final, ok := s.registry.Get(taskID); ok {
		events <- final
	}
	close(events)
	<-done
}

func (s *Server) notifyCallback(task tasks.Task) {
	callbackURL := stringValue(task.Request["callback_url"])
	if callbackURL == "" {
		return
	}
	payload := map[string]any{
		"businessTaskId":   task.BusinessTaskID,
		"scannerTaskId":    task.ScannerTaskID,
		"status":           task.Status,
		"progress":         task.Progress,
		"stageMessage":     task.StageMessage,
		"summary":          task.Summary,
		"resultObjectKey":  task.ResultObjectKey,
		"reportObjectKeys": task.ReportObjectKeys,
		"error":            task.Error,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		log.Printf("回调序列化失败 task=%s: %v", task.ScannerTaskID, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.CallbackTimeout)
	defer cancel()
	// 创建任务与首次回调的竞争：Spring 在 createTask 事务内调用扫描器，
	// 早于事务提交的 RUNNING 心跳/进度回调会拿到 404（任务尚不可见）。
	// 404 只意味着“任务还没落库”，安全可重试；其余错误按原口径告警不重试。
	backoffs := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 1000 * time.Millisecond, 1500 * time.Millisecond}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, callbackURL, bytes.NewReader(raw))
		if err != nil {
			log.Printf("回调请求构造失败 task=%s: %v", task.ScannerTaskID, err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if s.cfg.InternalToken != "" {
			req.Header.Set("X-Internal-Token", s.cfg.InternalToken)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			log.Printf("扫描回调失败 task=%s url=%s: %v", task.ScannerTaskID, callbackURL, err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound && attempt < len(backoffs) {
			select {
			case <-ctx.Done():
				log.Printf("扫描回调返回 404 且重试超时 task=%s", task.ScannerTaskID)
				return
			case <-time.After(backoffs[attempt]):
			}
			continue
		}
		if resp.StatusCode >= 300 {
			log.Printf("扫描回调返回非 2xx task=%s status=%d", task.ScannerTaskID, resp.StatusCode)
		}
		return
	}
}

// newSidecarProxy 把匹配前缀的请求原样（保留完整路径）反代到 sidecar 基址，
// 并注入服务间凭据。目标 URL 不含路径前缀（如 http://opensca-doc:8000）。
func newSidecarProxy(targetRaw, internalToken string) (http.Handler, error) {
	raw := strings.TrimSpace(targetRaw)
	if raw == "" {
		return nil, errors.New("sidecar URL 为空")
	}
	target, err := url.Parse(raw)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("sidecar URL 非法: %q", targetRaw)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	director := proxy.Director
	proxy.Director = func(req *http.Request) {
		director(req)
		req.Host = target.Host
		if internalToken != "" {
			req.Header.Set("X-Internal-Token", internalToken)
		}
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		writeError(w, http.StatusBadGateway, "sidecar 不可用: "+err.Error())
	}
	return proxy, nil
}

func readJSONObject(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	return readJSONObjectWithLimit(w, r, maxRequestBody)
}

// readJSONObjectWithLimit 允许特定端点使用更大的请求体上限（如合规 check-findings 需支持 10000 条 finding）。
func readJSONObjectWithLimit(w http.ResponseWriter, r *http.Request, limit int64) (map[string]any, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	var body map[string]any
	if err := dec.Decode(&body); err != nil {
		return nil, errors.New("请求体必须为 JSON 对象")
	}
	if body == nil {
		return nil, errors.New("请求体必须为 JSON 对象")
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}

func stringValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	default:
		return ""
	}
}

func stringSlice(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok {
		if strs, ok := v.([]string); ok {
			return strs, true
		}
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}
