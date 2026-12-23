package scanjob

import "testing"

func TestBuildScanConfig_OpenSCAConfigExplicit(t *testing.T) {
	t.Setenv("OPENSCA_CLI_CONFIG", "/app/config.json")
	cfg := (&ScanRunner{}).buildScanConfig(map[string]any{}, "/project", "/output", []string{"json"}, nil, nil)
	if cfg.OpenSCAConfig != "/app/config.json" {
		t.Fatalf("OpenSCAConfig = %q, want /app/config.json", cfg.OpenSCAConfig)
	}
}
