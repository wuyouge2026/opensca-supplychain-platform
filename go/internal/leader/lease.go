// Package leader 提供基于 Redis 的轻量分布式租约，用于多副本场景下的定时任务选主与互斥。
package leader

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const keyPrefix = "opensca:go:lock:"

// Lease 是一个 Redis 客户端封装的跨副本租约。
type Lease struct {
	client *redis.Client
	owner  string
}

// New 根据 Redis URL 创建租约客户端；空 URL 返回 (nil, nil)，表示单副本模式不限流。
func New(redisURL string) (*Lease, error) {
	raw := strings.TrimSpace(redisURL)
	if raw == "" {
		return nil, nil
	}
	opts, err := redis.ParseURL(raw)
	if err != nil {
		return nil, fmt.Errorf("解析 Redis 租约地址失败: %w", err)
	}
	host, _ := os.Hostname()
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	owner := fmt.Sprintf("%s-%d-%s", host, os.Getpid(), hex.EncodeToString(buf))
	return &Lease{client: redis.NewClient(opts), owner: owner}, nil
}

// TryAcquire 尝试获取命名租约；成功返回 true，已有其他副本持有时返回 false。
func (l *Lease) TryAcquire(ctx context.Context, name string, ttl time.Duration) (bool, error) {
	if l == nil || l.client == nil {
		return true, nil
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	ok, err := l.client.SetNX(ctx, keyPrefix+name, l.owner, ttl).Result()
	if err != nil {
		return false, err
	}
	return ok, nil
}

// Renew 续租（仅当当前持有者是自己时）。
func (l *Lease) Renew(ctx context.Context, name string, ttl time.Duration) (bool, error) {
	if l == nil || l.client == nil {
		return true, nil
	}
	ok, err := l.client.Eval(ctx, `
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("PEXPIRE", KEYS[1], ARGV[2])
end
return 0`, []string{keyPrefix + name}, l.owner, ttl.Milliseconds()).Int()
	if err != nil {
		return false, err
	}
	return ok == 1, nil
}

// Release 释放租约（仅当持有者是自己时）。
func (l *Lease) Release(ctx context.Context, name string) {
	if l == nil || l.client == nil {
		return
	}
	_, _ = l.client.Eval(ctx, `
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0`, []string{keyPrefix + name}, l.owner).Result()
}

// Close 关闭底层 Redis 客户端。
func (l *Lease) Close() error {
	if l == nil || l.client == nil {
		return nil
	}
	return l.client.Close()
}
