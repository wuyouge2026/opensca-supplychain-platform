package scan

import (
	"context"
	"testing"
)

func TestScanner_DirectOnlyFiltersToDirectDependencies(t *testing.T) {
	cfg := fixtureScanConfig(t, t.TempDir(), "standard")
	cfg.ScanScope = "direct_only"
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	// fixture dependency_doc.json 的根直接依赖经 lock 节点指向 lodash 与 @napi-rs/canvas；
	// 其它传递/无关组件不得保留在 direct_only 结果里。
	if report.TotalComponents != 2 {
		t.Fatalf("direct_only components = %d, want 2: %+v", report.TotalComponents, report.EnhancedComponents)
	}
	names := map[string]bool{}
	for _, ec := range report.EnhancedComponents {
		names[ec.Component.Name] = true
	}
	if !names["lodash"] || !names["@napi-rs/canvas"] {
		t.Fatalf("direct_only component names mismatch: %v", names)
	}
}
