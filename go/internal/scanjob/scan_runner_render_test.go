package scanjob

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"opensca/go/internal/artifacts"
)

func TestResolveFormats(t *testing.T) {
	// 缺省 → 仅 json
	scan, render, err := resolveFormats(map[string]any{})
	if err != nil || strings.Join(scan, ",") != "json" || len(render) != 0 {
		t.Errorf("缺省 formats 解析不符: scan=%v render=%v err=%v", scan, render, err)
	}
	// 混合 + 重复 + 未知：json 始终保留，cyclonedx 归 Go，html/pdf 归 sidecar，未知忽略
	scan, render, err = resolveFormats(map[string]any{"formats": []any{"json", "html", "cyclonedx", "pdf", "html", "xml"}})
	if err != nil || strings.Join(scan, ",") != "json,cyclonedx" || strings.Join(render, ",") != "html,pdf" {
		t.Errorf("混合 formats 解析不符: scan=%v render=%v err=%v", scan, render, err)
	}
	// 显式空数组 → 报错
	if _, _, err := resolveFormats(map[string]any{"formats": []any{}}); err == nil || !strings.Contains(err.Error(), "至少指定一种输出格式") {
		t.Errorf("空数组应报错: %v", err)
	}
	// 仅 html：Go 仍生成 json（report.json 依赖）
	scan, render, err = resolveFormats(map[string]any{"formats": []any{"html"}})
	if err != nil || strings.Join(scan, ",") != "json" || strings.Join(render, ",") != "html" {
		t.Errorf("仅 html 解析不符: scan=%v render=%v err=%v", scan, render, err)
	}
}

func TestReportStem(t *testing.T) {
	cases := map[string]string{
		"testdata/project": "project",
		"/tmp/x/demo":      "demo",
		"pkg-1.0.bin":      "pkg-1.0",
		".hidden":          ".hidden",
	}
	for in, want := range cases {
		if got := reportStem(in); got != want {
			t.Errorf("reportStem(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReportRenderClient_Errors(t *testing.T) {
	// 空 DocURL
	empty := &reportRenderClient{}
	if _, _, err := empty.render(context.Background(), map[string]any{}, []string{"html"}); err == nil || !strings.Contains(err.Error(), "OPENSCA_DOC_URL") {
		t.Errorf("空 DocURL 应报错: %v", err)
	}
	// 连接失败（关闭的 server）
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	failClient := &reportRenderClient{DocURL: closedURL, HTTPClient: &http.Client{}}
	if _, _, err := failClient.render(context.Background(), map[string]any{}, []string{"html"}); err == nil || !strings.Contains(err.Error(), "调用报告渲染服务失败") {
		t.Errorf("连接失败应报错: %v", err)
	}
	// 非 2xx + detail
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"detail":"report 无法还原为 Report 模型"}`))
	}))
	defer srv2.Close()
	client2 := &reportRenderClient{DocURL: srv2.URL, HTTPClient: srv2.Client()}
	if _, _, err := client2.render(context.Background(), map[string]any{}, []string{"html"}); err == nil ||
		!strings.Contains(err.Error(), "报告渲染服务返回 400") || !strings.Contains(err.Error(), "report 无法还原") {
		t.Errorf("4xx 应带回 detail: %v", err)
	}
	// 坏响应 JSON
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-json"))
	}))
	defer srv3.Close()
	client3 := &reportRenderClient{DocURL: srv3.URL, HTTPClient: srv3.Client()}
	if _, _, err := client3.render(context.Background(), map[string]any{}, []string{"html"}); err == nil || !strings.Contains(err.Error(), "无法解析") {
		t.Errorf("坏响应应报错: %v", err)
	}
}

func TestScanRunner_HTMLRenderedViaSidecar(t *testing.T) {
	binDir := buildFakeEngines(t)
	inputsDir := absPath(t, "..", "scan", "testdata", "inputs")
	rulesDir := absPath(t, "..", "scan", "testdata", "rules")
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	writeZip(t, filepath.Join(artifactsRoot, "inputs", "demo.zip"), map[string]string{
		"demo/package.json":             `{"name":"demo"}`,
		"demo/.github/workflows/ci.yml": "name: ci\n",
	})
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)
	t.Setenv("OPENSCA_TOOL_ROOTS", binDir)
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPEN_SCA_CLI_PATH", "")

	var mu sync.Mutex
	var gotPath, gotToken, gotMethod string
	var gotPayload map[string]any
	htmlContent := "<html><body>rendered</body></html>"
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotPath, gotToken, gotMethod = r.URL.Path, r.Header.Get("X-Internal-Token"), r.Method
		gotPayload = map[string]any{}
		_ = json.Unmarshal(body, &gotPayload)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"files": []map[string]any{{
				"format":        "html",
				"filename":      "report.html",
				"contentBase64": base64.StdEncoding.EncodeToString([]byte(htmlContent)),
			}},
			"failures": []any{},
		})
	}))
	defer sidecar.Close()

	exe := testExe()
	runner := &ScanRunner{
		Store: store, RulesDir: rulesDir,
		DocURL: sidecar.URL, InternalToken: "tok-123", RenderHTTPClient: sidecar.Client(),
	}
	res, err := runner.Run(context.Background(), map[string]any{
		"business_task_id": "biz-1", "project_id": "42", "project_name": "demo",
		"input_object_key": "inputs/demo.zip", "output_prefix": "scans/42/biz-1",
		"formats":           []any{"json", "html", "cyclonedx"},
		"report_template":    "evaluation",
		"trivy_path":        filepath.Join(binDir, "trivy"+exe),
		"semgrep_path":      filepath.Join(binDir, "semgrep"+exe),
		"osvscanner_path":   filepath.Join(binDir, "osv-scanner"+exe),
		"zizmor_path":       filepath.Join(binDir, "zizmor"+exe),
		"enable_cicd_check": true,
	}, nil)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotMethod != http.MethodPost || gotPath != "/api/internal/reports/render" {
		t.Errorf("sidecar 请求不符: %s %s", gotMethod, gotPath)
	}
	if gotToken != "tok-123" {
		t.Errorf("X-Internal-Token = %q, want tok-123", gotToken)
	}
	formats, _ := gotPayload["formats"].([]any)
	if len(formats) != 1 || formats[0] != "html" {
		t.Errorf("渲染 formats = %v, want [html]（cyclonedx 由 Go 自己渲染）", formats)
	}
	if gotPayload["report_template"] != "evaluation" {
		t.Errorf("渲染 report_template = %v, want evaluation", gotPayload["report_template"])
	}
	reportPayload, _ := gotPayload["report"].(map[string]any)
	if reportPayload == nil {
		t.Fatal("渲染请求缺少 report 对象")
	}
	if comps, _ := reportPayload["enhanced_components"].([]any); len(comps) != 7 {
		t.Errorf("report.enhanced_components = %d, want 7（Python Report 内部模型形态）", len(comps))
	}
	if findings, _ := reportPayload["all_findings"].([]any); len(findings) != 29 {
		t.Errorf("report.all_findings = %d, want 29", len(findings))
	}
	if reportPayload["project_name"] != "demo" {
		t.Errorf("report.project_name = %v", reportPayload["project_name"])
	}
	if _, hasRendererShape := reportPayload["components"]; hasRendererShape {
		t.Error("渲染负载不应是 JSONRenderer 形态（components/findings）")
	}
	if _, hasSummary := reportPayload["summary"]; hasSummary {
		t.Error("渲染负载不应包含 JSONRenderer 的 summary 字段")
	}
	firstComp, _ := reportPayload["enhanced_components"].([]any)[0].(map[string]any)
	if comp, _ := firstComp["component"].(map[string]any); comp == nil || comp["name"] == "" {
		t.Errorf("enhanced_components[0].component 结构不符: %v", firstComp)
	}

	// 上传结果：html 报告随目录上传
	keySet := map[string]bool{}
	for _, k := range res.ReportObjectKeys {
		keySet[k] = true
	}
	for _, want := range []string{
		"scans/42/biz-1/demo_html.html",
		"scans/42/biz-1/report.json",
		"scans/42/biz-1/demo_json.json",
		"scans/42/biz-1/demo_sbom.json",
	} {
		if !keySet[want] {
			t.Errorf("report_object_keys 缺少 %s: %v", want, res.ReportObjectKeys)
		}
	}
	htmlPath := filepath.Join(artifactsRoot, "scans", "42", "biz-1", "demo_html.html")
	data, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("读取已上传 HTML 失败: %v", err)
	}
	if string(data) != htmlContent {
		t.Errorf("HTML 内容不符: %q", data)
	}
}

func TestScanRunner_SidecarPDFFailurePropagates(t *testing.T) {
	binDir := buildFakeEngines(t)
	inputsDir := absPath(t, "..", "scan", "testdata", "inputs")
	rulesDir := absPath(t, "..", "scan", "testdata", "rules")
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	writeZip(t, filepath.Join(artifactsRoot, "inputs", "demo.zip"), map[string]string{"demo/a.txt": "hi"})
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)
	t.Setenv("OPENSCA_TOOL_ROOTS", binDir)
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPEN_SCA_CLI_PATH", "")

	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"files": []any{},
			"failures": []map[string]any{{
				"format": "pdf", "reason": "当前环境未安装 Playwright，无法生成 PDF",
			}},
		})
	}))
	defer sidecar.Close()
	runner := &ScanRunner{
		Store: store, RulesDir: rulesDir,
		DocURL: sidecar.URL, InternalToken: "tok", RenderHTTPClient: sidecar.Client(),
	}
	_, err := runner.Run(context.Background(), map[string]any{
		"business_task_id": "biz-pdf", "input_object_key": "inputs/demo.zip", "output_prefix": "out/pdf",
		"formats":    []any{"json", "pdf"},
		"trivy_path": filepath.Join(binDir, "trivy"+testExe()),
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "报告渲染失败") || !strings.Contains(err.Error(), "PDF") || !strings.Contains(err.Error(), "Playwright") {
		t.Fatalf("PDF 渲染失败应上抛可读原因，得到: %v", err)
	}
	// 失败时不得上传产物（避免 Spring 读到半套报告）
	if _, statErr := os.Stat(filepath.Join(artifactsRoot, "out", "pdf", "result.json")); statErr == nil {
		t.Error("渲染失败后不应上传 result.json")
	}
}

func TestScanRunner_SidecarMissingHTMLFilePropagates(t *testing.T) {
	binDir := buildFakeEngines(t)
	inputsDir := absPath(t, "..", "scan", "testdata", "inputs")
	rulesDir := absPath(t, "..", "scan", "testdata", "rules")
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	writeZip(t, filepath.Join(artifactsRoot, "inputs", "demo.zip"), map[string]string{"demo/a.txt": "hi"})
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)
	t.Setenv("OPENSCA_TOOL_ROOTS", binDir)
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPEN_SCA_CLI_PATH", "")

	// sidecar 声称成功但没返回 html 文件 → 必须报错而不是静默缺格式
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"files": []any{}, "failures": []any{}})
	}))
	defer sidecar.Close()
	runner := &ScanRunner{
		Store: store, RulesDir: rulesDir,
		DocURL: sidecar.URL, InternalToken: "tok", RenderHTTPClient: sidecar.Client(),
	}
	_, err := runner.Run(context.Background(), map[string]any{
		"business_task_id": "biz-miss", "input_object_key": "inputs/demo.zip", "output_prefix": "out/miss",
		"formats":    []any{"json", "html"},
		"trivy_path": filepath.Join(binDir, "trivy"+testExe()),
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "未返回 HTML 格式") {
		t.Fatalf("缺少指定格式应报错，得到: %v", err)
	}
}
