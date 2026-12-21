package config

import (
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("OPENSCA_GO_ADDR", "")
	t.Setenv("OPENSCA_INTERNAL_TOKEN", "")
	t.Setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "")
	t.Setenv("OPENSCA_DOC_URL", "")
	t.Setenv("OPENSCA_AI_URL", "")
	t.Setenv("OPENSCA_GO_CONFIG_FILE", "")
	t.Setenv("OPENSCA_VERSION", "")
	cfg := Load()
	if cfg.Addr != ":8000" {
		t.Fatalf("Addr = %q, want :8000", cfg.Addr)
	}
	if cfg.DocURL != "http://opensca-doc:8000" || cfg.AIURL != "http://opensca-ai:8000" {
		t.Fatalf("sidecar defaults wrong: %q %q", cfg.DocURL, cfg.AIURL)
	}
	if cfg.CallbackTimeout != 30*time.Second || cfg.TaskTimeout != 60*time.Minute || cfg.TaskTTL != 24*time.Hour {
		t.Fatalf("timeout defaults wrong: %+v", cfg)
	}
	if cfg.MaxTasks != 1000 || cfg.Version != "dev" {
		t.Fatalf("max/version defaults wrong: %+v", cfg)
	}
}

func TestLoadEnvOverrides(t *testing.T) {
	t.Setenv("OPENSCA_GO_ADDR", "127.0.0.1:9001")
	t.Setenv("OPENSCA_INTERNAL_TOKEN", " tok ")
	t.Setenv("OPENSCA_INTERNAL_TOKEN_PREVIOUS", "old")
	t.Setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "Spring-API, 10.0.0.1 ,,")
	t.Setenv("OPENSCA_DOC_URL", "http://doc:8001")
	t.Setenv("OPENSCA_AI_URL", "http://ai:8002")
	t.Setenv("OPENSCA_GO_CONFIG_FILE", "/tmp/cfg.json")
	t.Setenv("OPENSCA_GO_CALLBACK_TIMEOUT", "3s")
	t.Setenv("OPENSCA_GO_TASK_TIMEOUT", "5m")
	t.Setenv("OPENSCA_GO_TASK_TTL", "2h")
	t.Setenv("OPENSCA_GO_MAX_TASKS", "12")
	t.Setenv("OPENSCA_VERSION", "v9")
	cfg := Load()
	if cfg.Addr != "127.0.0.1:9001" || cfg.InternalToken != "tok" || cfg.InternalTokenPrevious != "old" {
		t.Fatalf("basic env wrong: %+v", cfg)
	}
	if len(cfg.AllowedOutboundHosts) != 2 || cfg.AllowedOutboundHosts[0] != "spring-api" || cfg.AllowedOutboundHosts[1] != "10.0.0.1" {
		t.Fatalf("allowed hosts wrong: %#v", cfg.AllowedOutboundHosts)
	}
	if cfg.CallbackTimeout != 3*time.Second || cfg.TaskTimeout != 5*time.Minute || cfg.TaskTTL != 2*time.Hour {
		t.Fatalf("timeouts wrong: %+v", cfg)
	}
	if cfg.MaxTasks != 12 || cfg.Version != "v9" {
		t.Fatalf("max/version wrong: %+v", cfg)
	}
}

func TestLoadInvalidNumbersFallback(t *testing.T) {
	t.Setenv("OPENSCA_GO_MAX_TASKS", "abc")
	t.Setenv("OPENSCA_GO_CALLBACK_TIMEOUT", "nonsense")
	t.Setenv("OPENSCA_GO_TASK_TTL", "-1s")
	cfg := Load()
	if cfg.MaxTasks != 1000 {
		t.Fatalf("MaxTasks = %d, want fallback 1000", cfg.MaxTasks)
	}
	if cfg.CallbackTimeout != 30*time.Second {
		t.Fatalf("CallbackTimeout = %v, want 30s", cfg.CallbackTimeout)
	}
	if cfg.TaskTTL != 24*time.Hour {
		t.Fatalf("TaskTTL = %v, want 24h", cfg.TaskTTL)
	}
}
