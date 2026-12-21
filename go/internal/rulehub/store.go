package rulehub

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Channel 是通道元数据（字段名与 Python store 返回的 dict 对齐）。
type Channel struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	Upstream        string `json:"upstream"`
	Description     string `json:"description"`
	CreatedAt       string `json:"created_at"`
	LatestVersion   string `json:"latest_version"`
	LatestCreatedAt string `json:"latest_created_at"`
	VersionCount    int64  `json:"version_count"`
}

// VersionRow 是版本列表项。
type VersionRow struct {
	Channel   string `json:"channel"`
	Version   string `json:"version"`
	FileCount int64  `json:"file_count"`
	TotalSize int64  `json:"total_size"`
	Notes     string `json:"notes"`
	CreatedAt string `json:"created_at"`
}

// Package 是更新包登记信息。
type Package struct {
	ID          int64  `json:"id"`
	Channel     string `json:"channel"`
	Version     string `json:"version"`
	Kind        string `json:"kind"`
	BaseVersion string `json:"base_version"`
	Filename    string `json:"filename"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	CreatedAt   string `json:"created_at"`
}

// Job 是同步/发布任务。
type Job struct {
	ID         int64  `json:"id"`
	Channel    string `json:"channel"`
	JobType    string `json:"job_type"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

const storeSchema = `
CREATE TABLE IF NOT EXISTS channels (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL DEFAULT 'upload',
    upstream    TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS versions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    channel       TEXT NOT NULL,
    version       TEXT NOT NULL,
    file_count    INTEGER NOT NULL DEFAULT 0,
    total_size    INTEGER NOT NULL DEFAULT 0,
    manifest_json TEXT NOT NULL DEFAULT '{}',
    notes         TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(channel, version)
);
CREATE TABLE IF NOT EXISTS packages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    channel      TEXT NOT NULL,
    version      TEXT NOT NULL,
    kind         TEXT NOT NULL,
    base_version TEXT NOT NULL DEFAULT '',
    filename     TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    size         INTEGER NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(channel, version, kind, base_version)
);
CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    channel     TEXT NOT NULL DEFAULT '',
    job_type    TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'running',
    detail      TEXT NOT NULL DEFAULT '',
    started_at  TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_versions_channel ON versions(channel, id DESC);
CREATE INDEX IF NOT EXISTS idx_packages_channel ON packages(channel, id DESC);
`

// Store 是 RuleHub SQLite 元数据存储（与 Python 版表结构一致，可读同一 rulehub.db）。
type Store struct {
	db *sql.DB
}

// NewStore 打开/初始化 SQLite 数据库。
func NewStore(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	// 单连接：SQLite 写串行化，RuleHub 量级足够；也避免 per-connection PRAGMA 差异。
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec("PRAGMA busy_timeout=30000"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(storeSchema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close 关闭数据库。
func (s *Store) Close() error { return s.db.Close() }

// ── channels ─────────────────────────────────────────────────

// CreateChannel 新建通道（重名返回错误）。
func (s *Store) CreateChannel(name, kind, upstream, description string) (Channel, error) {
	if _, err := s.db.Exec(
		"INSERT INTO channels(name, kind, upstream, description) VALUES(?,?,?,?)",
		name, kind, upstream, description); err != nil {
		return Channel{}, err
	}
	ch, _, err := s.GetChannel(name)
	return ch, err
}

// GetChannel 查询通道；不存在返回 found=false。
func (s *Store) GetChannel(name string) (Channel, bool, error) {
	row := s.db.QueryRow(
		"SELECT id, name, kind, upstream, description, created_at FROM channels WHERE name=?", name)
	var ch Channel
	if err := row.Scan(&ch.ID, &ch.Name, &ch.Kind, &ch.Upstream, &ch.Description, &ch.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Channel{}, false, nil
		}
		return Channel{}, false, err
	}
	if err := s.fillChannelLatest(&ch); err != nil {
		return Channel{}, false, err
	}
	return ch, true, nil
}

// ListChannels 列出通道（含最新版本与版本数）。
func (s *Store) ListChannels() ([]Channel, error) {
	rows, err := s.db.Query(
		"SELECT id, name, kind, upstream, description, created_at FROM channels ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Channel{}
	for rows.Next() {
		var ch Channel
		if err := rows.Scan(&ch.ID, &ch.Name, &ch.Kind, &ch.Upstream, &ch.Description, &ch.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := s.fillChannelLatest(&out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) fillChannelLatest(ch *Channel) error {
	var ver, created sql.NullString
	err := s.db.QueryRow(
		"SELECT version, created_at FROM versions WHERE channel=? ORDER BY id DESC LIMIT 1",
		ch.Name).Scan(&ver, &created)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	ch.LatestVersion = ver.String
	ch.LatestCreatedAt = created.String
	return s.db.QueryRow("SELECT COUNT(*) FROM versions WHERE channel=?", ch.Name).Scan(&ch.VersionCount)
}

// UpdateChannelUpstream 更新 upstream JSON 文本。
func (s *Store) UpdateChannelUpstream(name, upstream string) error {
	_, err := s.db.Exec("UPDATE channels SET upstream=? WHERE name=?", upstream, name)
	return err
}

// UpdateChannelDescription 更新描述。
func (s *Store) UpdateChannelDescription(name, description string) error {
	_, err := s.db.Exec("UPDATE channels SET description=? WHERE name=?", description, name)
	return err
}

// DeleteChannel 删除通道及其版本/包记录。
func (s *Store) DeleteChannel(name string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	res1, err := tx.Exec("DELETE FROM versions WHERE channel=?", name)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec("DELETE FROM packages WHERE channel=?", name); err != nil {
		return false, err
	}
	res2, err := tx.Exec("DELETE FROM channels WHERE name=?", name)
	if err != nil {
		return false, err
	}
	n1, _ := res1.RowsAffected()
	n2, _ := res2.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n1+n2 > 0, nil
}

// ── versions ─────────────────────────────────────────────────

// PublishVersion 写入版本行与 full 包登记（manifest 含 full_package 时）。
func (s *Store) PublishVersion(channel, version string, manifest map[string]any, notes string) error {
	files, _ := manifest["files"].([]map[string]any)
	if files == nil {
		files = toMapSlice(manifest["files"])
	}
	total := int64(toInt64(manifest["total_size"]))
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(
		"INSERT INTO versions(channel, version, file_count, total_size, manifest_json, notes) VALUES(?,?,?,?,?,?)",
		channel, version, len(files), total, string(rawManifest), notes); err != nil {
		return err
	}
	if full, ok := manifest["full_package"].(map[string]any); ok {
		if _, err := tx.Exec(
			"INSERT INTO packages(channel, version, kind, base_version, filename, sha256, size) VALUES(?,?,?,?,?,?,?)",
			channel, version, "full", "", toStr(full["filename"]), toStr(full["sha256"]), toInt64(full["size"])); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetVersion 返回版本详情（含解析后的 manifest）；不存在返回 found=false。
func (s *Store) GetVersion(channel, version string) (map[string]any, bool, error) {
	var id, fileCount, totalSize int64
	var manifestJSON, notes, createdAt string
	err := s.db.QueryRow(
		"SELECT id, file_count, total_size, manifest_json, notes, created_at FROM versions WHERE channel=? AND version=?",
		channel, version).Scan(&id, &fileCount, &totalSize, &manifestJSON, &notes, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var manifest map[string]any
	if manifestJSON == "" {
		manifestJSON = "{}"
	}
	if err := json.Unmarshal([]byte(manifestJSON), &manifest); err != nil {
		manifest = map[string]any{}
	}
	return map[string]any{
		"id":         id,
		"channel":    channel,
		"version":    version,
		"file_count": fileCount,
		"total_size": totalSize,
		"manifest":   manifest,
		"notes":      notes,
		"created_at": createdAt,
	}, true, nil
}

// LatestVersion 返回最新版本号（无版本返回空串）。
func (s *Store) LatestVersion(channel string) (string, error) {
	var version string
	err := s.db.QueryRow(
		"SELECT version FROM versions WHERE channel=? ORDER BY id DESC LIMIT 1", channel).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return version, err
}

// ListVersions 返回版本列表（新→旧）。
func (s *Store) ListVersions(channel string, limit int) ([]VersionRow, error) {
	rows, err := s.db.Query(
		"SELECT channel, version, file_count, total_size, notes, created_at FROM versions WHERE channel=? ORDER BY id DESC LIMIT ?",
		channel, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VersionRow{}
	for rows.Next() {
		var v VersionRow
		if err := rows.Scan(&v.Channel, &v.Version, &v.FileCount, &v.TotalSize, &v.Notes, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// MaxVersionID 返回通道当前最大版本 id（无版本返回 0）。
func (s *Store) MaxVersionID(channel string) (int64, error) {
	var m sql.NullInt64
	if err := s.db.QueryRow("SELECT MAX(id) FROM versions WHERE channel=?", channel).Scan(&m); err != nil {
		return 0, err
	}
	return m.Int64, nil
}

// ListVersionsBefore 返回需要清理的旧版本名（保留最近 keep 个；beforeIDInclusive 及之前）。
func (s *Store) ListVersionsBefore(channel string, beforeIDInclusive int64, keep int) ([]string, error) {
	rows, err := s.db.Query(
		"SELECT version FROM versions WHERE channel=? AND id<=? ORDER BY id DESC LIMIT -1 OFFSET ?",
		channel, beforeIDInclusive, keep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeleteVersionRecords 删除版本及关联包登记（清理旧版本时调用）。
func (s *Store) DeleteVersionRecords(channel, version string) error {
	if _, err := s.db.Exec("DELETE FROM versions WHERE channel=? AND version=?", channel, version); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM packages WHERE channel=? AND version=?", channel, version)
	return err
}

// ── packages ─────────────────────────────────────────────────

// RegisterPackage 登记更新包（按 channel/version/kind/base_version 覆盖）。
func (s *Store) RegisterPackage(channel, version, kind, baseVersion, filename, sha256 string, size int64) error {
	_, err := s.db.Exec(
		"INSERT OR REPLACE INTO packages(channel, version, kind, base_version, filename, sha256, size) VALUES(?,?,?,?,?,?,?)",
		channel, version, kind, baseVersion, filename, sha256, size)
	return err
}

// GetPackage 查询更新包登记；不存在返回 found=false。
func (s *Store) GetPackage(channel, version, kind, baseVersion string) (Package, bool, error) {
	row := s.db.QueryRow(
		"SELECT id, channel, version, kind, base_version, filename, sha256, size, created_at FROM packages WHERE channel=? AND version=? AND kind=? AND base_version=?",
		channel, version, kind, baseVersion)
	var p Package
	if err := row.Scan(&p.ID, &p.Channel, &p.Version, &p.Kind, &p.BaseVersion, &p.Filename, &p.SHA256, &p.Size, &p.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Package{}, false, nil
		}
		return Package{}, false, err
	}
	return p, true, nil
}

// ── jobs ─────────────────────────────────────────────────────

// CreateJob 创建 running 任务并返回 id。
func (s *Store) CreateJob(channel, jobType string) (int64, error) {
	res, err := s.db.Exec("INSERT INTO jobs(channel, job_type) VALUES(?,?)", channel, jobType)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishJob 结束任务（detail 截断到 4000 字节）。
func (s *Store) FinishJob(jobID int64, status, detail string) error {
	if len(detail) > 4000 {
		detail = detail[:4000]
	}
	_, err := s.db.Exec(
		"UPDATE jobs SET status=?, detail=?, finished_at=datetime('now') WHERE id=?",
		status, detail, jobID)
	return err
}

func (s *Store) rawJob(jobID int64) (Job, bool, error) {
	var j Job
	err := s.db.QueryRow(
		"SELECT id, channel, job_type, status, detail, started_at, finished_at FROM jobs WHERE id=?",
		jobID).Scan(&j.ID, &j.Channel, &j.JobType, &j.Status, &j.Detail, &j.StartedAt, &j.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, nil
	}
	if err != nil {
		return Job{}, false, err
	}
	return j, true, nil
}

// GetJob 查询任务；running 超过 staleSeconds 时懒清理为 failed。
func (s *Store) GetJob(jobID int64, staleSeconds int) (Job, bool, error) {
	j, found, err := s.rawJob(jobID)
	if err != nil || !found {
		return j, found, err
	}
	if j.Status == "running" && staleSeconds > 0 && jobIsStale(j.StartedAt, staleSeconds) {
		_ = s.FinishJob(jobID, "failed", fmt.Sprintf("任务超过 %ds 无进展，判定为僵死（超时懒清理）", staleSeconds))
		return s.rawJob(jobID)
	}
	return j, true, nil
}

// ListJobs 返回任务历史（新→旧），并进行超时懒清理。
func (s *Store) ListJobs(channel string, limit, staleSeconds int) ([]Job, error) {
	var rows *sql.Rows
	var err error
	if channel != "" {
		rows, err = s.db.Query("SELECT id FROM jobs WHERE channel=? ORDER BY id DESC LIMIT ?", channel, limit)
	} else {
		rows, err = s.db.Query("SELECT id FROM jobs ORDER BY id DESC LIMIT ?", limit)
	}
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Job, 0, len(ids))
	for _, id := range ids {
		j, found, err := s.GetJob(id, staleSeconds)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, j)
		}
	}
	return out, nil
}

// RunningJob 返回通道当前运行中的任务（先做超时懒清理）。
func (s *Store) RunningJob(channel string, staleSeconds int) (Job, bool, error) {
	rows, err := s.db.Query("SELECT id FROM jobs WHERE channel=? AND status='running' ORDER BY id DESC", channel)
	if err != nil {
		return Job{}, false, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return Job{}, false, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Job{}, false, err
	}
	for _, id := range ids {
		j, found, err := s.GetJob(id, staleSeconds)
		if err != nil {
			return Job{}, false, err
		}
		if found && j.Status == "running" {
			return j, true, nil
		}
	}
	return Job{}, false, nil
}

// ReapRunningJobs 启动时把遗留 running 任务标记失败。
func (s *Store) ReapRunningJobs() (int, error) {
	jobs, err := s.ListJobs("", 10000, 0)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, j := range jobs {
		if j.Status == "running" {
			if err := s.FinishJob(j.ID, "failed", "服务重启导致同步任务中断，请重新触发"); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

func jobIsStale(startedAt string, staleSeconds int) bool {
	startedAt = strings.TrimSpace(startedAt)
	if startedAt == "" {
		return false
	}
	t, err := time.Parse("2006-01-02 15:04:05", startedAt)
	if err != nil {
		return false
	}
	return time.Since(t.UTC()) > time.Duration(staleSeconds)*time.Second
}

// 兼容 map 中由 JSON 解码得到的 []any。
func toMapSlice(v any) []map[string]any {
	switch t := v.(type) {
	case []map[string]any:
		return t
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func toStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func toInt64(v any) int64 {
	switch t := v.(type) {
	case int:
		return int64(t)
	case int64:
		return t
	case float64:
		return int64(t)
	case json.Number:
		n, _ := t.Int64()
		return n
	default:
		return 0
	}
}
