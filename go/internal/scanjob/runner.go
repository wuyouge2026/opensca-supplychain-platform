// Package scanjob defines the scan runner interface used by the HTTP task API.
//
// Phase 0 只提供接口与“未接入”占位 runner（如实失败，不伪造扫描结果）；
// Phase 2 会把 19 个引擎的编排/规则/评分迁入 Go 并替换默认 Runner。
package scanjob

import (
	"context"
	"errors"
)

// ProgressFunc 上报阶段进度（percent 0-100）。
type ProgressFunc func(percent int, message string)

// Result 是扫描任务成功结束时的结果。
type Result struct {
	Summary          map[string]any
	ResultObjectKey  string
	ReportObjectKeys []string
}

// Runner 执行一次扫描任务。
type Runner interface {
	Run(ctx context.Context, request map[string]any, progress ProgressFunc) (Result, error)
}

// UnavailableRunner 在 Go 扫描运行时尚未接入时如实失败，避免返回假结果。
type UnavailableRunner struct{}

// ErrNotMigrated 表示 Go 扫描核心尚未迁移完成。
var ErrNotMigrated = errors.New("Go 扫描运行时尚未接入（Phase 2 迁移中）；当前请使用 Python scanner 服务")

// Run 实现 Runner。
func (UnavailableRunner) Run(ctx context.Context, request map[string]any, progress ProgressFunc) (Result, error) {
	return Result{}, ErrNotMigrated
}
