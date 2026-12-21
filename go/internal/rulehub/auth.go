package rulehub

import (
	"crypto/subtle"
	"strings"
)

// Identity 是认证后的调用方身份。
type Identity struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

const (
	RoleAdmin  = "admin"
	RoleReader = "reader"
)

type tokenEntry struct {
	token    string
	identity Identity
}

// TokenRegistry 是静态 Bearer Token 注册表（同一角色可并存多 Token 以支持轮换）。
type TokenRegistry struct {
	entries []tokenEntry
}

// NewTokenRegistry 构造注册表：name=="admin" → admin 角色，其余 → reader。
func NewTokenRegistry(pairs []TokenPair) *TokenRegistry {
	r := &TokenRegistry{}
	for _, p := range pairs {
		role := RoleReader
		if p.Name == "admin" {
			role = RoleAdmin
		}
		r.entries = append(r.entries, tokenEntry{
			token:    p.Token,
			identity: Identity{Name: p.Name, Role: role},
		})
	}
	return r
}

// Authenticate 常量时间比较 Bearer Token；未命中返回 false。
func (r *TokenRegistry) Authenticate(bearer string) (Identity, bool) {
	if bearer == "" {
		return Identity{}, false
	}
	for _, e := range r.entries {
		if len(e.token) == len(bearer) &&
			subtle.ConstantTimeCompare([]byte(e.token), []byte(bearer)) == 1 {
			return e.identity, true
		}
	}
	return Identity{}, false
}

// BearerToken 解析 Authorization: Bearer <token>。
func BearerToken(header string) string {
	header = strings.TrimSpace(header)
	if len(header) >= 7 && strings.EqualFold(header[:7], "bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}
