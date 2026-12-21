package scan

import (
	"context"
	"net/http"
	"os"
	"time"
)

// EnsureActivitySnapshot 在快照缺失或超过 interval 时刷新 activity-snapshot.json。
// 供 opensca-go 内置定时刷新任务调用（替代旧 Celery libpack_refresh 的 activity 段）。
func EnsureActivitySnapshot(ctx context.Context, outPath, token string, maxRepos int, interval time.Duration, client *http.Client, now time.Time) (bool, error) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	if info, err := os.Stat(outPath); err == nil && now.Sub(info.ModTime()) < interval {
		return false, nil
	}
	if _, _, err := RefreshActivitySnapshot(ctx, outPath, token, maxRepos, client, now); err != nil {
		return false, err
	}
	return true, nil
}
