package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func engineExe() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func fixtureScanConfig(t *testing.T, outDir, strategy string) Config {
	t.Helper()
	binDir := buildFakeEngines(t)
	inputsDir, err := filepath.Abs(filepath.Join("testdata", "inputs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)
	exe := engineExe()
	return Config{
		ProjectPath:     filepath.Join("testdata", "project"),
		OutputDir:       outDir,
		Formats:         []string{"json"},
		TrivyBin:        filepath.Join(binDir, "trivy"+exe),
		Trivy:           TrivyOptions{ScanType: "fs", Timeout: 30 * time.Second},
		SemgrepBin:      filepath.Join(binDir, "semgrep"+exe),
		Semgrep:         SemgrepOptions{Config: "auto", Timeout: 30 * time.Second},
		OSVBin:          filepath.Join(binDir, "osv-scanner"+exe),
		OSV:             OSVOptions{Timeout: 30 * time.Second},
		ZizmorBin:       filepath.Join(binDir, "zizmor"+exe),
		EnableCicdCheck: true,
		RulesDir:        filepath.Join("testdata", "rules"),
		DedupStrategy:   strategy,
		Now:             func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
	}
}

func TestScanner_NoEnginesConfigured_ReportsHonestly(t *testing.T) {
	outDir := t.TempDir()
	cfg := Config{
		ProjectPath: filepath.Join("testdata", "project"),
		OutputDir:   outDir,
		RulesDir:    filepath.Join("testdata", "rules"),
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if len(report.EngineCoverage) != 18 {
		t.Fatalf("engine_coverage 阶段数 = %d, want 18", len(report.EngineCoverage))
	}
	byStage := map[string]StageSummary{}
	for _, s := range report.EngineCoverage {
		byStage[s.Stage] = s
	}
	for _, stage := range []string{"trivy", "semgrep", "depreach", "osvscanner", "jelly", "dast", "iast", "fuzzing", "code_clone", "secret", "provenance", "misconfig", "zizmor", "activityCheck", "containerCheck"} {
		entry, ok := byStage[stage]
		if !ok {
			t.Fatalf("缺少阶段 %s", stage)
		}
		if entry.Ran || entry.Error != "未启用" {
			t.Errorf("阶段 %s 未配置时应为 未启用，得到 ran=%v error=%q", stage, entry.Ran, entry.Error)
		}
	}
	// 规则型探针：默认规则启用 → 规则已加载，0 组件 0 命中，ran=true + note
	if e := byStage["versionPolicy"]; !e.Ran || e.Findings != 0 || e.Note != "规则已加载，未命中" {
		t.Errorf("versionPolicy 覆盖摘要不符: %+v", e)
	}
	if e := byStage["cnVuln"]; !e.Ran || e.Findings != 0 || !strings.HasPrefix(e.Note, "JSON ") {
		t.Errorf("cnVuln 覆盖摘要不符: %+v", e)
	}
	if report.TotalComponents != 0 || len(report.AllFindings) != 0 {
		t.Errorf("无输入时应为 0 组件 0 发现，得到 %d/%d", report.TotalComponents, len(report.AllFindings))
	}
	if _, err := os.Stat(filepath.Join(outDir, "project_json.json")); err != nil {
		t.Errorf("报告 JSON 未生成: %v", err)
	}
}

func TestScanner_TrivyUnavailable_SkipsWithReason(t *testing.T) {
	cfg := Config{
		ProjectPath: filepath.Join("testdata", "project"),
		OutputDir:   t.TempDir(),
		RulesDir:    filepath.Join("testdata", "rules"),
		TrivyBin:    filepath.Join(t.TempDir(), "does-not-exist-trivy"),
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	for _, s := range report.EngineCoverage {
		if s.Stage == "trivy" {
			if s.Ran || !strings.HasPrefix(s.Error, "Trivy CLI 不可用") {
				t.Errorf("trivy 不可用时应如实跳过，得到 %+v", s)
			}
			return
		}
	}
	t.Fatal("缺少 trivy 阶段")
}

func TestScanner_UnsupportedEngineConfigured_ReportsReason(t *testing.T) {
	cfg := Config{
		ProjectPath:      filepath.Join("testdata", "project"),
		OutputDir:        t.TempDir(),
		RulesDir:         filepath.Join("testdata", "rules"),
		DepreachPath:     "/opt/depreach",
		JellyBin:         "/usr/local/bin/jelly",
		EnableSecretScan: true,
		EnableIast:       true,
		EnableFuzzing:    true,
		EnableCodeClone:  true,
		DastURL:          "https://example.com",
		DastPath:         "/usr/local/bin/nuclei",
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	byStage := map[string]StageSummary{}
	for _, s := range report.EngineCoverage {
		byStage[s.Stage] = s
	}
	for _, stage := range []string{"depreach", "dast"} {
		e, ok := byStage[stage]
		if !ok {
			t.Fatalf("缺少阶段 %s", stage)
		}
		if e.Ran {
			t.Errorf("阶段 %s 在适配器/工具不可用时应如实跳过", stage)
		}
		if e.Error == "" || e.Error == "未启用" {
			t.Errorf("阶段 %s 应给出具体原因，得到 error=%q", stage, e.Error)
		}
	}
	// code_clone 已迁入（Go MinHash）：testdata/project 无跨文件克隆 → ran=true, findings=0
	if e := byStage["code_clone"]; !e.Ran || e.Findings != 0 {
		t.Errorf("code_clone 阶段应真实运行且无命中: %+v", e)
	}
	// jelly 已迁入：配置了不存在的二进制时应如实报“Jelly CLI 不可用”
	if e := byStage["jelly"]; e.Ran || !strings.HasPrefix(e.Error, "Jelly CLI 不可用") {
		t.Errorf("jelly 不可用时应如实跳过: %+v", e)
	}
	// secret 已迁入：testdata/project 无敏感信息 → ran=true, findings=0
	if e := byStage["secret"]; !e.Ran || e.Findings != 0 {
		t.Errorf("secret 阶段应真实运行且无命中: %+v", e)
	}
	// iast / fuzzing 已迁入：无外部报告 → 退化为内置启发式（ran=true）并记降级
	for _, stage := range []string{"iast", "fuzzing"} {
		if e := byStage[stage]; !e.Ran || e.Findings != 0 {
			t.Errorf("%s 阶段应真实运行（内置启发式）且无命中: %+v", stage, e)
		}
	}
	degs, _ := report.DetectorStatus["degradations"].([]map[string]any)
	degraded := map[string]bool{}
	for _, d := range degs {
		if engine, ok := d["engine"].(string); ok {
			degraded[engine] = true
		}
	}
	if !degraded["iast"] || !degraded["fuzzing"] {
		t.Errorf("无外部报告时 iast/fuzzing 应记降级: %v", degs)
	}
	// dast_precheck 在配置了 path/url 时应运行（无发现）
	if e := byStage["dast_precheck"]; !e.Ran || e.Findings != 0 {
		t.Errorf("dast_precheck 覆盖摘要不符: %+v", e)
	}
}

func TestScanner_DedupStrategyNoneKeepsRuleFindings(t *testing.T) {
	stdReport, err := (&Scanner{Config: fixtureScanConfig(t, t.TempDir(), "standard")}).Run(context.Background())
	if err != nil {
		t.Fatalf("standard 扫描失败: %v", err)
	}
	noneReport, err := (&Scanner{Config: fixtureScanConfig(t, t.TempDir(), "none")}).Run(context.Background())
	if err != nil {
		t.Fatalf("none 扫描失败: %v", err)
	}
	if len(stdReport.AllFindings) != 29 {
		t.Fatalf("standard findings = %d, want 29", len(stdReport.AllFindings))
	}
	// dedup=none 时 CN_VULN_001 的 4 条命中不会被折叠为 1 条，且 semgrep/zizmor 项目级发现原样保留
	cnCount := countFindingsByRule(noneReport.AllFindings, "CN_VULN_001")
	if cnCount != 4 {
		t.Errorf("dedup=none 时 CN_VULN_001 = %d, want 4（无去重）", cnCount)
	}
	if len(noneReport.AllFindings) <= len(stdReport.AllFindings) {
		t.Errorf("dedup=none findings (%d) 应多于 standard (%d)", len(noneReport.AllFindings), len(stdReport.AllFindings))
	}
	// 去重前后评分应基于同一组发现（CNVuln 折叠后取最后一条 medium=40；none 时 4 条合计更高）
	if noneReport.OverallScore < stdReport.OverallScore {
		t.Errorf("none 综合分 %.2f 不应低于 standard %.2f", noneReport.OverallScore, stdReport.OverallScore)
	}
}

func TestScanner_InvalidInputs(t *testing.T) {
	if _, err := (&Scanner{Config: Config{ProjectPath: filepath.Join("testdata", "no-such-dir"), OutputDir: t.TempDir()}}).Run(context.Background()); err == nil {
		t.Error("项目路径不存在时应报错")
	}
	if _, err := (&Scanner{Config: Config{ProjectPath: filepath.Join("testdata", "project")}}).Run(context.Background()); err == nil {
		t.Error("输出目录为空时应报错")
	}
}

func TestBuildAndWriteResultJSON(t *testing.T) {
	outDir := t.TempDir()
	report := &Report{
		OverallScore:    75.1,
		OverallLevel:    "High",
		TotalComponents: 7,
		AllFindings:     make([]Finding, 29),
	}
	payload := BuildResultJSON("biz-1", nil, "demo", report)
	path, err := WriteResultJSON(outDir, payload)
	if err != nil {
		t.Fatalf("写 result.json 失败: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["business_task_id"] != "biz-1" || got["project_name"] != "demo" ||
		got["overall_score"].(float64) != 75.1 || got["overall_level"] != "High" ||
		got["total_components"].(float64) != 7 || got["total_findings"].(float64) != 29 {
		t.Errorf("result.json 内容不符: %v", got)
	}
	if v, ok := got["project_id"]; !ok || v != nil {
		t.Errorf("project_id 应为 null: %v", got["project_id"])
	}
}

func TestScanner_DetectorStatusReportsReadiness(t *testing.T) {
	outDir := t.TempDir()
	cfg := fixtureScanConfig(t, outDir, "standard")
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	readiness, ok := report.DetectorStatus["dataReadiness"].(map[string]any)
	if !ok {
		t.Fatalf("detector_status 缺少 dataReadiness: %v", report.DetectorStatus)
	}
	for _, key := range []string{"cn_vuln_db", "malicious_packages", "source_risk_domains", "license_db"} {
		entry, ok := readiness[key].(map[string]any)
		if !ok {
			t.Fatalf("dataReadiness 缺少 %s", key)
		}
		if present, _ := entry["present"].(bool); !present {
			t.Errorf("%s 应为 present=true: %v", key, entry)
		}
	}
	if _, ok := report.DetectorStatus["degradations"].([]map[string]any); !ok {
		t.Errorf("degradations 类型不符: %T", report.DetectorStatus["degradations"])
	}
}

func TestScoreCalculator_ReportJSONFields(t *testing.T) {
	outDir := t.TempDir()
	report, err := (&Scanner{Config: fixtureScanConfig(t, outDir, "standard")}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	data := RenderReportJSON(report)
	if data.SchemaVersion != "1.0" || data.ProjectName != "project" || data.Engine.Name != "OpenSCA Scanner" {
		t.Errorf("报告头部字段不符: %+v", data)
	}
	if data.Summary.TotalComponents != 7 || data.Summary.TotalFindings != 29 || data.Summary.VulnerableComponents != 3 {
		t.Errorf("summary 不符: %+v", data.Summary)
	}
	if len(data.Findings) != 29 || len(data.Components) != 7 || len(data.SBOM) != 7 {
		t.Errorf("findings/components/sbom 长度不符: %d/%d/%d", len(data.Findings), len(data.Components), len(data.SBOM))
	}
	if data.Findings[0].SchemaVersion != 1 {
		t.Error("findings 缺少 schemaVersion=1")
	}
	if data.RiskLevelDistribution["High"] != 3 || data.RiskLevelDistribution["Medium"] != 2 || data.RiskLevelDistribution["Critical"] != 0 {
		t.Errorf("risk_level_distribution 不符: %v", data.RiskLevelDistribution)
	}
	if data.ExecutiveSummary != nil || data.ComplianceResults != nil {
		t.Error("未启用摘要/合规时应输出 null")
	}
}
