package guard

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func withLookup(t *testing.T, fn func(string) ([]net.IP, error)) {
	t.Helper()
	old := LookupIP
	LookupIP = fn
	t.Cleanup(func() { LookupIP = old })
}

func TestValidateOutboundURL_BlocksDangerousTargets(t *testing.T) {
	withLookup(t, func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	})
	cases := []struct {
		name string
		url  string
	}{
		{"loopback", "http://127.0.0.1:8080/x"},
		{"localhost", "http://localhost/x"},
		{"private10", "http://10.0.0.5/x"},
		{"private192", "http://192.168.1.10/x"},
		{"private172", "http://172.16.0.1/x"},
		{"linklocal-metadata", "http://169.254.169.254/latest/meta-data/"},
		{"ipv6-loopback", "http://[::1]/x"},
		{"ipv6-ula", "http://[fc00::1]/x"},
		{"cgnat", "http://100.64.1.1/x"},
		{"suffix-local", "http://svc.local/x"},
		{"suffix-internal", "http://metadata.google.internal/x"},
		{"bad-scheme", "file:///etc/passwd"},
		{"empty", "  "},
		{"missing-host", "http:///x"},
		{"zero", "http://0.0.0.0/x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateOutboundURL(tc.url, nil, "扫描回调地址")
			if err == nil {
				t.Fatalf("expected rejection for %q", tc.url)
			}
			var unsafeErr *UnsafeInputError
			if !errors.As(err, &unsafeErr) {
				t.Fatalf("err type = %T, want *UnsafeInputError", err)
			}
		})
	}
}

func TestValidateOutboundURL_AllowsPublicAndAllowlisted(t *testing.T) {
	withLookup(t, func(host string) ([]net.IP, error) {
		switch host {
		case "example.com":
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		case "rebind.example":
			return []net.IP{net.ParseIP("10.1.2.3")}, nil
		default:
			return nil, errors.New("no such host")
		}
	})
	if err := ValidateOutboundURL("https://example.com/callback", nil, "扫描回调地址"); err != nil {
		t.Fatalf("public host rejected: %v", err)
	}
	// 内部服务主机经白名单显式放行（对应 OPENSCA_ALLOWED_OUTBOUND_HOSTS=spring-api）
	if err := ValidateOutboundURL("http://spring-api:8080/api/internal/scanner/callback", []string{"spring-api"}, "扫描回调地址"); err != nil {
		t.Fatalf("allowlisted host rejected: %v", err)
	}
	// 解析到内网的域名必须拒绝（DNS rebinding）
	if err := ValidateOutboundURL("https://rebind.example/x", nil, "扫描回调地址"); err == nil {
		t.Fatalf("host resolving to private IP should be rejected")
	}
	// 无法解析的主机 fail-closed
	if err := ValidateOutboundURL("https://unknown.invalid/x", nil, "扫描回调地址"); err == nil || !strings.Contains(err.Error(), "无法解析") {
		t.Fatalf("unresolved host err = %v, want 无法解析", err)
	}
}
