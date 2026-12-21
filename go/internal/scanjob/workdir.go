package scanjob

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CleanupStaleWorkDirs 清理扫描工作目录根下遗留的 opensca-scan-go-* 目录：
// 正常扫描结束会 defer os.RemoveAll，但进程崩溃时可能残留大目录；
// 启动时仅清理修改时间超过 maxAge 的扫描目录，不触碰其它目录。
func CleanupStaleWorkDirs(root string, maxAge time.Duration, now time.Time) int {
	root = strings.TrimSpace(root)
	if root == "" {
		return 0
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	removed := 0
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "opensca-scan-go-") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) < maxAge {
			continue
		}
		if err := os.RemoveAll(filepath.Join(root, entry.Name())); err == nil {
			removed++
		}
	}
	return removed
}
