package quality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLevenshteinAndTyposquat(t *testing.T) {
	if got := levenshtein("lodash", "lodash", 2); got != 0 {
		t.Fatalf("identical distance = %d", got)
	}
	if got := levenshtein("lodsh", "lodash", 2); got != 1 {
		t.Fatalf("lodsh distance = %d, want 1", got)
	}
	if hit, signal, _ := checkName("lodsh", "npm", nil, 2); !hit || signal != "name-similarity" {
		t.Fatalf("lodsh check = %v/%s, want typosquat", hit, signal)
	}
	if hit, _, _ := checkName("lodash", "npm", nil, 2); hit {
		t.Fatal("popular exact name must not be flagged")
	}
}

func TestEvaluateAndWriteOutputs(t *testing.T) {
	dir := t.TempDir()
	libpack := filepath.Join(dir, "libpack")
	if err := os.MkdirAll(filepath.Join(libpack, "platform"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(libpack, "platform", "malicious_packages.json"), []byte(`[
		{"name":"evilpkg","type":"malicious","language":"pypi"}
	]`), 0o600); err != nil {
		t.Fatal(err)
	}
	dataset := filepath.Join(dir, "dataset.json")
	if err := os.WriteFile(dataset, []byte(`{
		"meta":{"dataset_id":"unit"},
		"samples":[
			{"name":"evilpkg","ecosystem":"pypi","label":1},
			{"name":"lodash","ecosystem":"npm","label":0},
			{"name":"lodsh","ecosystem":"npm","label":0}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Evaluate(dataset, libpack)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	counts := report["counts"].(map[string]any)
	if counts["tp"] != 1 || counts["fn"] != 0 || counts["tn"] != 1 || counts["fp"] != 1 {
		t.Fatalf("counts = %v", counts)
	}
	metrics := report["metrics"].(map[string]any)
	if metrics["precision"] != 0.5 || metrics["recall"] != 1.0 {
		t.Fatalf("metrics = %v", metrics)
	}
	md := ToMarkdown(report)
	if !strings.Contains(md, "Precision") || !strings.Contains(md, "lodsh") {
		t.Fatalf("markdown unexpected: %s", md)
	}
	jsonPath, mdPath, err := WriteOutputs(report, filepath.Join(dir, "out"), time.Unix(0, 0))
	if err != nil {
		t.Fatalf("WriteOutputs: %v", err)
	}
	for _, p := range []string{jsonPath, mdPath} {
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) == 0 {
			t.Fatalf("output %s missing/empty: %v", p, err)
		}
	}
}
