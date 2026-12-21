// Package auth implements the internal service-to-service credential check
// (X-Internal-Token) with fail-closed semantics and rotation grace support.
package auth

import (
	"crypto/subtle"
	"errors"
	"strings"
)

var (
	// ErrNotConfigured 表示服务端未配置内部凭据：必须拒绝（503），不能放行。
	ErrNotConfigured = errors.New("internal token not configured")
	// ErrInvalidToken 表示请求缺失或提供了错误的内部凭据（401）。
	ErrInvalidToken = errors.New("invalid internal token")
)

// InternalTokenChecker 校验 /api/internal/** 的共享凭据。
//
// 与 Python auth.require_internal_token 同一契约：未配置一律拒绝；
// 同时支持上一代凭据（轮换宽限期）；比较使用常量时间避免时序侧信道。
type InternalTokenChecker struct {
	current  string
	previous string
}

// NewInternalTokenChecker 构造校验器；空字符串表示未配置。
func NewInternalTokenChecker(current, previous string) *InternalTokenChecker {
	return &InternalTokenChecker{
		current:  strings.TrimSpace(current),
		previous: strings.TrimSpace(previous),
	}
}

// Validate 校验客户端提供的凭据。
func (c *InternalTokenChecker) Validate(provided string) error {
	if c == nil || c.current == "" {
		return ErrNotConfigured
	}
	provided = strings.TrimSpace(provided)
	if provided == "" {
		return ErrInvalidToken
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(c.current)) == 1 {
		return nil
	}
	if c.previous != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(c.previous)) == 1 {
		return nil
	}
	return ErrInvalidToken
}
