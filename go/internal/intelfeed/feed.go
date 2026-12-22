// Package intelfeed 把 Go 扫描产出的组件写入共享卷，供情报采集桥读取。
//
// Phase 3p：旧 Python api 下线后不再更新 scan_results.json；扫描主链路走
// Go 扫描 + Spring/MySQL。本包在每次扫描报告生成后落一份轻量组件feed
// （$DATA_DIR/intel-components/<business_task_id>.json），替代 legacy JSON。
package intelfeed

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"opensca/go/internal/scan"
)

// Component 是喂给情报采集器的组件条目（字段与旧 intel_bridge 输出对齐）。
type Component struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	ProjectID   string `json:"project_id"`
	ProjectName string `json:"project_name"`
	ScanID      string `json:"scan_id"`
}

// Feed 是单次扫描的组件清单。
type Feed struct {
	BusinessTaskID string      `json:"business_task_id"`
	ProjectID      string      `json:"project_id"`
	ProjectName    string      `json:"project_name"`
	ScannedAt      string      `json:"scanned_at"`
	Components     []Component `json:"components"`
}

// DirFromEnv 返回组件 feed 目录。
func DirFromEnv() string {
	if dir := strings.TrimSpace(os.Getenv("OPENSCA_INTEL_FEED_DIR")); dir != "" {
		return dir
	}
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		dataDir = "/app/data"
	}
	return filepath.Join(dataDir, "intel-components")
}

// Build 从扫描报告提取去重后的组件列表（EnhancedComponents 为主，AllFindings 兜底）。
func Build(report *scan.Report, businessTaskID, projectID, projectName string, now time.Time) Feed {
	feed := Feed{
		BusinessTaskID: businessTaskID,
		ProjectID:      projectID,
		ProjectName:    projectName,
		ScannedAt:      now.UTC().Format(time.RFC3339),
		Components:     []Component{},
	}
	seen := map[string]bool{}
	add := func(name, version string) {
		name = strings.TrimSpace(name)
		version = strings.TrimSpace(version)
		if name == "" {
			return
		}
		key := name + "\x00" + version
		if seen[key] {
			return
		}
		seen[key] = true
		feed.Components = append(feed.Components, Component{
			Name:        name,
			Version:     version,
			ProjectID:   projectID,
			ProjectName: projectName,
			ScanID:      businessTaskID,
		})
	}
	if report != nil {
		for _, ec := range report.EnhancedComponents {
			add(ec.Component.Name, ec.Component.Version)
		}
		for _, f := range report.AllFindings {
			add(f.ComponentName, f.ComponentVersion)
		}
	}
	return feed
}

// Write 原子写入 feed 文件（0600），并按保留策略裁剪旧文件；返回文件路径。
func Write(report *scan.Report, businessTaskID, projectID, projectName string) (string, error) {
	dir := DirFromEnv()
	now := time.Now()
	path, err := WriteToDir(dir, report, businessTaskID, projectID, projectName, now)
	if err != nil {
		return "", err
	}
	PruneDir(dir, now, feedMaxFiles(), feedRetention())
	return path, nil
}

func feedMaxFiles() int {
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_INTEL_FEED_MAX_FILES")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return 2000
}

func feedRetention() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_INTEL_FEED_RETENTION_DAYS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return time.Duration(n) * 24 * time.Hour
		}
	}
	return 30 * 24 * time.Hour
}

// PruneDir 清理超过 maxAge 的 feed，并仅保留最新的 maxFiles 个。
func PruneDir(dir string, now time.Time, maxFiles int, maxAge time.Duration) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	items := make([]item, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		if maxAge > 0 && now.Sub(info.ModTime()) > maxAge {
			_ = os.Remove(p)
			continue
		}
		items = append(items, item{path: p, mod: info.ModTime()})
	}
	if maxFiles > 0 && len(items) > maxFiles {
		sort.Slice(items, func(i, j int) bool { return items[i].mod.After(items[j].mod) })
		for _, it := range items[maxFiles:] {
			_ = os.Remove(it.path)
		}
	}
}

// WriteToDir 写入指定目录（测试/复用）。
func WriteToDir(dir string, report *scan.Report, businessTaskID, projectID, projectName string, now time.Time) (string, error) {
	if strings.TrimSpace(businessTaskID) == "" {
		return "", fmt.Errorf("business_task_id 不能为空")
	}
	feed := Build(report, businessTaskID, projectID, projectName, now)
	raw, err := json.Marshal(feed)
	if err != nil {
		return "", fmt.Errorf("序列化组件 feed 失败: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("创建组件 feed 目录失败: %w", err)
	}
	name := sanitizeFileName(businessTaskID) + ".json"
	path := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, ".intel-feed-*.tmp")
	if err != nil {
		return "", fmt.Errorf("创建组件 feed 临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("写入组件 feed 失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("关闭组件 feed 文件失败: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", fmt.Errorf("保存组件 feed 失败: %w", err)
	}
	_ = os.Chmod(path, 0o600)
	return path, nil
}

var writeMu sync.Mutex

func sanitizeFileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "scan"
	}
	return out
}

// LockWrite 串行化同进程内 feed 写入（多副本各自写不同 business_task_id，文件名不冲突）。
func LockWrite(fn func() error) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	return fn()
}
