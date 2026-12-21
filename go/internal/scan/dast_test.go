package scan

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseNucleiOutput_ArrayAndJSONL(t *testing.T) {
	arrayRaw := `[{"template-id":"http-missing-hsts","info":{"name":"Missing HSTS","description":"HSTS missing","severity":"high","classification":{"cwe-id":["CWE-319"],"cvss-score":5.3}},"matched-at":"https://example.com/","matcher-name":"hsts","type":"http"}]`
	items := ParseNucleiOutput([]byte(arrayRaw), "local")
	if len(items) != 1 {
		t.Fatalf("JSON 数组解析数量不符: %d", len(items))
	}
	item := items[0]
	if item["id"] != "http-missing-hsts" || item["name"] != "Missing HSTS" || item["severity"] != "high" || item["url"] != "https://example.com/" || item["type"] != "dast" {
		t.Errorf("数组条目归一化不符: %+v", item)
	}
	extra, _ := item["extra_data"].(map[string]any)
	if extra["template_id"] != "http-missing-hsts" || extra["matcher_name"] != "hsts" || extra["cwe_id"] != "CWE-319" || extra["cvss_score"] != 5.3 || extra["source"] != "nuclei" || extra["run_mode"] != "local" {
		t.Errorf("extra_data 不符: %+v", extra)
	}

	jsonlRaw := "{\"template-id\":\"t1\",\"info\":{\"severity\":\"unknown\"},\"matched-at\":\"http://a/x\"}\nnot-json\n{\"template-id\":\"t2\",\"info\":{\"name\":\"N2\",\"severity\":\"critical\"},\"matched-at\":\"http://b/\"}\n"
	items = ParseNucleiOutput([]byte(jsonlRaw), "local")
	if len(items) != 2 {
		t.Fatalf("JSONL 解析数量不符: %d", len(items))
	}
	if items[0]["id"] != "t1" || items[0]["severity"] != "medium" || items[0]["description"] != "http://a/x" || items[0]["name"] != "未知漏洞" {
		t.Errorf("缺省字段归一化不符: %+v", items[0])
	}
	if items[1]["severity"] != "critical" || items[1]["name"] != "N2" {
		t.Errorf("第二条归一化不符: %+v", items[1])
	}
	if empty := ParseNucleiOutput([]byte("  \n"), "local"); len(empty) != 0 {
		t.Errorf("空输出应返回空列表")
	}
}

func TestRunNuclei_Errors(t *testing.T) {
	if _, err := RunNuclei(context.Background(), "", "http://x", "", 0); err == nil || !strings.Contains(err.Error(), "dast_path") {
		t.Errorf("空工具路径应报错: %v", err)
	}
	if _, err := RunNuclei(context.Background(), filepath.Join(t.TempDir(), "missing"), "http://x", "", 0); err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Errorf("不存在工具应报错: %v", err)
	}
}

func TestDastStage_OutboundGuardBlocksPrivateTarget(t *testing.T) {
	called := false
	cfg := Config{
		ProjectPath: filepath.Join("testdata", "project"),
		OutputDir:   t.TempDir(),
		RulesDir:    filepath.Join("testdata", "rules"),
		DastURL:     "http://127.0.0.1:8080/app",
		DastPath:    "/usr/bin/nuclei",
		DastScan: func(ctx context.Context, targetURL, toolPath, templatesDir string) ([]map[string]any, error) {
			called = true
			return nil, nil
		},
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if called {
		t.Error("目标未通过出站校验时不应调用扫描器")
	}
	stage := stageBy(t, report, "dast")
	if stage.Ran || !strings.Contains(stage.Error, "出站安全校验") {
		t.Errorf("dast 阶段应因出站校验失败而跳过: %+v", stage)
	}
}

func TestDastStage_RunsAndMerges(t *testing.T) {
	var gotURL, gotTemplates string
	cfg := Config{
		ProjectPath:          filepath.Join("testdata", "project"),
		OutputDir:            t.TempDir(),
		RulesDir:             filepath.Join("testdata", "rules"),
		DastURL:              "http://127.0.0.1:8080/app",
		DastPath:             "/usr/bin/nuclei",
		DastTemplatesDir:     "/opt/nuclei-templates",
		AllowedOutboundHosts: []string{"127.0.0.1"},
		DastScan: func(ctx context.Context, targetURL, toolPath, templatesDir string) ([]map[string]any, error) {
			gotURL, gotTemplates = targetURL, templatesDir
			return ParseNucleiOutput([]byte(`{"template-id":"http-missing-hsts","info":{"name":"Missing HSTS","description":"HSTS missing","severity":"high"},"matched-at":"http://127.0.0.1:8080/app"}`), "local"), nil
		},
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if gotURL != cfg.DastURL || gotTemplates != cfg.DastTemplatesDir {
		t.Errorf("DastScan 参数不符: url=%q templates=%q", gotURL, gotTemplates)
	}
	stage := stageBy(t, report, "dast")
	if !stage.Ran || stage.Findings != 1 || stage.Error != "" {
		t.Errorf("dast 阶段摘要不符: %+v", stage)
	}
	found := false
	for _, f := range report.AllFindings {
		if f.RuleID == "http-missing-hsts" {
			found = true
			if f.Category != "dynamic_security" || f.Severity != "high" || f.ExtraData["source"] != "dast" || !strings.Contains(f.Description, "HSTS missing") {
				t.Errorf("DAST 发现合并不符: %+v", f)
			}
		}
	}
	if !found {
		t.Errorf("报告缺少 DAST 发现: %+v", report.AllFindings)
	}
}

func TestDastStage_NoToolSkipsHonestly(t *testing.T) {
	cfg := Config{
		ProjectPath:          filepath.Join("testdata", "project"),
		OutputDir:            t.TempDir(),
		RulesDir:             filepath.Join("testdata", "rules"),
		DastURL:              "http://127.0.0.1:8080/app",
		AllowedOutboundHosts: []string{"127.0.0.1"},
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	stage := stageBy(t, report, "dast")
	if stage.Ran || !strings.Contains(stage.Error, "DAST 工具不可用") {
		t.Errorf("未配置 DAST 工具应如实跳过: %+v", stage)
	}
}
