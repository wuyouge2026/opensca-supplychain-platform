// Package guard implements the outbound URL safety check (SSRF guard) that the
// Python service exposes as scan_guard.assert_safe_outbound_url.
//
// 规则：只允许 http/https；拒绝本机、私网、链路本地与云元数据地址；
// 显式列入 OPENSCA_ALLOWED_OUTBOUND_HOSTS 的主机直接放行（例如 spring-api）。
package guard

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// LookupIP 可被测试替换，避免依赖真实 DNS。
var LookupIP = net.LookupIP

// UnsafeInputError 表示请求入参不满足安全约束（对应 Python 的 UnsafeInputError）。
type UnsafeInputError struct {
	Msg string
}

func (e *UnsafeInputError) Error() string { return e.Msg }

func unsafe(format string, args ...any) error {
	return &UnsafeInputError{Msg: fmt.Sprintf(format, args...)}
}

var blockedHostnames = map[string]bool{
	"localhost":                true,
	"metadata":                 true,
	"metadata.google.internal": true,
	"instance-data":            true,
}

// ValidateOutboundURL 校验服务端将要访问的 URL 是否安全。
//
// allowedHosts 为小写主机名白名单（直接放行，不做 IP 判定）。
func ValidateOutboundURL(raw string, allowedHosts []string, purpose string) error {
	if purpose == "" {
		purpose = "出站 URL"
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return unsafe("%s 不能为空", purpose)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return unsafe("%s 格式不合法: %v", purpose, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return unsafe("%s 仅允许 http/https: %s", purpose, raw)
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(u.Hostname(), "["), "]"))
	if host == "" {
		return unsafe("%s 缺少主机名: %s", purpose, raw)
	}
	for _, allowed := range allowedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return nil
		}
	}
	if blockedHostnames[host] || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") {
		return unsafe("%s 指向本机/内网主机名，已拒绝: %s", purpose, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if blockedIP(ip) {
			return unsafe("%s 指向本机/私网/链路本地地址，已拒绝: %s", purpose, host)
		}
		return nil
	}
	ips, err := LookupIP(host)
	if err != nil {
		return unsafe("%s 主机无法解析，已拒绝: %s (%v)", purpose, host, err)
	}
	if len(ips) == 0 {
		return unsafe("%s 主机无可用地址，已拒绝: %s", purpose, host)
	}
	for _, ip := range ips {
		if blockedIP(ip) {
			return unsafe("%s 解析到本机/私网地址，已拒绝: %s -> %s", purpose, host, ip.String())
		}
	}
	return nil
}

func blockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10 (CGNAT) 与 198.18.0.0/15（基准测试网段）也视为内网。
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}
