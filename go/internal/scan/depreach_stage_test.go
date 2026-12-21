package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func stageBy(t *testing.T, report *Report, name string) StageSummary {
	t.Helper()
	for _, stage := range report.EngineCoverage {
		if stage.Stage == name {
			return stage
		}
	}
	t.Fatalf("缺少阶段 %s", name)
	return StageSummary{}
}

func TestDepReachStage_MergesSidecarFindings(t *testing.T) {
	outDir := t.TempDir()
	cfg := fixtureScanConfig(t, outDir, "standard")
	cfg.DepreachPath = "/usr/local/lib/python3.13/site-packages"
	called := 0
	var gotProject, gotPath string
	cfg.DepReachScan = func(ctx context.Context, projectPath, depreachPath string) ([]map[string]any, string, error) {
		called++
		gotProject, gotPath = projectPath, depreachPath
		return []map[string]any{{
			"id": "CVE-2024-99999", "title": "requests - CVE-2024-99999",
			"description": "depreach desc", "severity": "high", "cvss_score": 8.1,
			"package_name": "requests", "package_version": "2.19.0", "fixed_version": "2.31.0",
			"source": "depreach", "purl": "pkg:pypi/requests@2.19.0", "cwe": "CWE-400",
			"reachability": map[string]any{"CVE-2024-99999": map[string]any{"is_reachable": true, "reason": "call path found"}},
			"references":   []string{"https://example.invalid/advisory"},
		}}, "", nil
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if called != 1 || gotPath != cfg.DepreachPath || gotProject != cfg.ProjectPath {
		t.Fatalf("DepReach 适配器调用不符: called=%d project=%q path=%q", called, gotProject, gotPath)
	}
	stage := stageBy(t, report, "depreach")
	if !stage.Ran || stage.Findings != 1 || stage.Error != "" {
		t.Errorf("depreach 阶段摘要不符: %+v", stage)
	}
	var found *Finding
	for i := range report.AllFindings {
		if report.AllFindings[i].RuleID == "CVE-2024-99999" {
			found = &report.AllFindings[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("未合并 DepReach 发现: %+v", report.AllFindings)
	}
	if found.Category != "vulnerability" || found.ComponentName != "requests" || found.ComponentVersion != "2.19.0" {
		t.Errorf("DepReach 发现字段不符: %+v", found)
	}
	if found.ExtraData["source"] != "depreach" || found.ExtraData["is_reachable"] != true || found.ExtraData["cwe"] != "CWE-400" {
		t.Errorf("DepReach extra_data 不符: %+v", found.ExtraData)
	}
	if !strings.HasPrefix(found.Description, "[DepReach][REACHABLE]") {
		t.Errorf("可达发现描述应带 [DepReach][REACHABLE]: %q", found.Description)
	}
}

func TestDepReachStage_DegradesHonestly(t *testing.T) {
	cases := []struct {
		name string
		scan func(ctx context.Context, projectPath, depreachPath string) ([]map[string]any, string, error)
		want string
	}{
		{"adapter nil", nil, "适配器未配置"},
		{"sidecar skipped", func(ctx context.Context, projectPath, depreachPath string) ([]map[string]any, string, error) {
			return nil, "DepReach 扫描失败: Only Python projects are supported", nil
		}, "Only Python projects are supported"},
		{"sidecar error", func(ctx context.Context, projectPath, depreachPath string) ([]map[string]any, string, error) {
			return nil, "", errors.New("connection refused")
		}, "DepReach 扫描失败: connection refused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outDir := t.TempDir()
			cfg := fixtureScanConfig(t, outDir, "standard")
			cfg.DepreachPath = "/usr/local/lib/python3.13/site-packages"
			cfg.DepReachScan = tc.scan
			report, err := (&Scanner{Config: cfg}).Run(context.Background())
			if err != nil {
				t.Fatalf("DepReach 降级不应使整个扫描失败: %v", err)
			}
			stage := stageBy(t, report, "depreach")
			if stage.Ran || stage.Findings != 0 || !strings.Contains(stage.Error, tc.want) {
				t.Errorf("depreach 降级摘要不符: %+v (want error contains %q)", stage, tc.want)
			}
		})
	}
}
