package tasks

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store 是任务注册表的 SQLite 持久化后端（OPENSCA_GO_TASK_DB）。
//
// 为什么需要：Go 扫描任务注册表原为纯内存（tasks.Registry），opensca-go 容器重启/滚动升级
// 会丢失在途任务，只能等 Spring Reaper（30 分钟阈值）兜底。持久化后，重启时未完成
// （queued/running）的任务会被重新入队执行，避免任务卡死与人工重提。
type Store struct {
	db   *sql.DB
	path string
}

// OpenStore 打开（必要时创建）SQLite 任务库。
func OpenStore(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("任务持久化路径不能为空")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("创建任务库目录失败: %w", err)
	}
	// 新建库文件时收紧权限为 0600（库内含任务请求/结果元数据，放在共享卷上也不应被其他进程读）。
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
		f, createErr := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if createErr != nil {
			return nil, fmt.Errorf("创建任务库文件失败: %w", createErr)
		}
		_ = f.Close()
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("打开任务库失败: %w", err)
	}
	// modernc/sqlite 单文件写入对并发连接敏感（易 SQLITE_BUSY）；任务状态写入量小，
	// 限制单连接串行化写入，避免并发任务下报数据库锁错误。
	db.SetMaxOpenConns(1)
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS scan_tasks (
			scanner_task_id TEXT PRIMARY KEY,
			business_task_id TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			progress INTEGER NOT NULL DEFAULT 0,
			stage_message TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			summary_json TEXT NOT NULL DEFAULT '{}',
			result_object_key TEXT NOT NULL DEFAULT '',
			report_object_keys_json TEXT NOT NULL DEFAULT '[]',
			request_json TEXT NOT NULL DEFAULT '{}',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_tasks_updated ON scan_tasks(updated_at)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("初始化任务库失败: %w", err)
		}
	}
	return &Store{db: db, path: path}, nil
}

// Close 关闭底层数据库连接。
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// isSensitiveRequestKey 判定任务请求字段是否属于凭据（不落盘）：
// 仅匹配明确凭据名字，避免误伤 input_object_key/output_prefix 等业务字段。
func isSensitiveRequestKey(key string) bool {
	lower := strings.ToLower(key)
	return lower == "api_key" || strings.HasSuffix(lower, "_api_key") ||
		strings.Contains(lower, "secret") || strings.Contains(lower, "password") ||
		strings.Contains(lower, "token")
}

// sanitizeRequestForStorage 复制请求并清空凭据字段（如 llm_api_key），
// 防止密钥随任务持久化到 SQLite 文件；重启恢复时 AI/LLM 为关闭状态，不需要这些密钥。
func sanitizeRequestForStorage(request map[string]any) map[string]any {
	if request == nil {
		return map[string]any{}
	}
	clean := make(map[string]any, len(request))
	for k, v := range request {
		lower := strings.ToLower(k)
		if isSensitiveRequestKey(k) {
			clean[k] = ""
			continue
		}
		// repo_url/dast_url 等 URL 可能内嵌 user:password@ 或 token；落盘/Redis 前去掉 userinfo。
		if lower == "url" || strings.HasSuffix(lower, "_url") {
			clean[k] = sanitizeURLUserinfo(v)
			continue
		}
		clean[k] = v
	}
	return clean
}

// sanitizeURLUserinfo 移除 URL 中的 userinfo（保留 scheme/host/path/query），
// 避免私有仓库/回调地址中内嵌的账号口令被持久化到 SQLite/Redis。
// 私有仓库凭据应通过 OPENSCA_SCM_TOKEN/OPENSCA_SCM_USERNAME 注入。
func sanitizeURLUserinfo(v any) any {
	raw, ok := v.(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return v
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return v
	}
	u.User = nil
	return u.String()
}

func mustJSONString(v any, fallback string) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fallback
	}
	return string(raw)
}

// Save 插入或更新一条任务记录。
func (s *Store) Save(t *Task) error {
	if s == nil || s.db == nil {
		return nil
	}
	if t == nil {
		return fmt.Errorf("任务不能为空")
	}
	summary := t.Summary
	if summary == nil {
		summary = map[string]any{}
	}
	request := sanitizeRequestForStorage(t.Request)
	keys := t.ReportObjectKeys
	if keys == nil {
		keys = []string{}
	}
	_, err := s.db.Exec(
		`INSERT INTO scan_tasks (scanner_task_id, business_task_id, status, progress, stage_message, error,
			summary_json, result_object_key, report_object_keys_json, request_json, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(scanner_task_id) DO UPDATE SET
			business_task_id=excluded.business_task_id,
			status=excluded.status,
			progress=excluded.progress,
			stage_message=excluded.stage_message,
			error=excluded.error,
			summary_json=excluded.summary_json,
			result_object_key=excluded.result_object_key,
			report_object_keys_json=excluded.report_object_keys_json,
			request_json=excluded.request_json,
			updated_at=excluded.updated_at`,
		t.ScannerTaskID,
		t.BusinessTaskID,
		t.Status,
		t.Progress,
		t.StageMessage,
		t.Error,
		mustJSONString(summary, "{}"),
		t.ResultObjectKey,
		mustJSONString(keys, "[]"),
		mustJSONString(request, "{}"),
		t.CreatedAt.UTC().Format(time.RFC3339Nano),
		t.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("保存任务记录失败: %w", err)
	}
	return nil
}

// Delete 删除一条任务记录。
func (s *Store) Delete(id string) error {
	if s == nil || s.db == nil {
		return nil
	}
	_, err := s.db.Exec(`DELETE FROM scan_tasks WHERE scanner_task_id = ?`, id)
	return err
}

// LoadAll 读取全部任务（按创建时间升序：恢复入队顺序稳定）。
func (s *Store) LoadAll() ([]*Task, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.Query(
		`SELECT scanner_task_id, business_task_id, status, progress, stage_message, error,
			summary_json, result_object_key, report_object_keys_json, request_json, created_at, updated_at
		 FROM scan_tasks ORDER BY created_at ASC, scanner_task_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取任务库失败: %w", err)
	}
	defer rows.Close()
	out := []*Task{}
	for rows.Next() {
		t := &Task{}
		var summaryJSON, keysJSON, requestJSON, createdAt, updatedAt string
		if err := rows.Scan(
			&t.ScannerTaskID, &t.BusinessTaskID, &t.Status, &t.Progress, &t.StageMessage, &t.Error,
			&summaryJSON, &t.ResultObjectKey, &keysJSON, &requestJSON, &createdAt, &updatedAt,
		); err != nil {
			return nil, fmt.Errorf("解析任务记录失败: %w", err)
		}
		t.Summary = map[string]any{}
		if summaryJSON != "" {
			_ = json.Unmarshal([]byte(summaryJSON), &t.Summary)
		}
		if t.Summary == nil {
			t.Summary = map[string]any{}
		}
		t.ReportObjectKeys = []string{}
		if keysJSON != "" {
			_ = json.Unmarshal([]byte(keysJSON), &t.ReportObjectKeys)
		}
		if t.ReportObjectKeys == nil {
			t.ReportObjectKeys = []string{}
		}
		t.Request = map[string]any{}
		if requestJSON != "" {
			_ = json.Unmarshal([]byte(requestJSON), &t.Request)
		}
		if t.Request == nil {
			t.Request = map[string]any{}
		}
		if parsed, err := time.Parse(time.RFC3339Nano, createdAt); err == nil {
			t.CreatedAt = parsed
		}
		if parsed, err := time.Parse(time.RFC3339Nano, updatedAt); err == nil {
			t.UpdatedAt = parsed
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
