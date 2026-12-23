package scanjob

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"opensca/go/internal/artifacts"
)

func testExe() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

var (
	fakeOnce sync.Once
	fakeDir  string
	fakeErr  error
)

// buildFakeEngines 构建 ../scan/testdata/fakeengine 并复制为 trivy/semgrep/osv-scanner/zizmor。
func buildFakeEngines(t *testing.T) string {
	t.Helper()
	fakeOnce.Do(func() {
		dir, err := os.MkdirTemp("", "opensca-scanjob-fakes-")
		if err != nil {
			fakeErr = err
			return
		}
		scanDir, err := filepath.Abs(filepath.Join("..", "scan"))
		if err != nil {
			fakeErr = err
			return
		}
		exe := testExe()
		baseBin := filepath.Join(dir, "fakeengine"+exe)
		cmd := exec.Command("go", "build", "-o", baseBin, "./testdata/fakeengine")
		cmd.Dir = scanDir
		if out, err := cmd.CombinedOutput(); err != nil {
			fakeErr = errors.New("构建假引擎失败: " + err.Error() + "\n" + string(out))
			return
		}
		data, err := os.ReadFile(baseBin)
		if err != nil {
			fakeErr = err
			return
		}
		for _, name := range []string{"trivy", "semgrep", "osv-scanner", "zizmor"} {
			if err := os.WriteFile(filepath.Join(dir, name+exe), data, 0o755); err != nil {
				fakeErr = err
				return
			}
		}
		fakeDir = dir
	})
	if fakeErr != nil {
		t.Fatalf("准备假引擎失败: %v", fakeErr)
	}
	return fakeDir
}

func absPath(t *testing.T, rel ...string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(rel...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// writeZip 创建 zip 文件（entries: name -> content）。
func writeZip(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRequestPaths(t *testing.T) {
	toolsRoot := t.TempDir()
	toolPath := filepath.Join(toolsRoot, "trivy"+testExe())
	if err := os.WriteFile(toolPath, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	missingTool := filepath.Join(toolsRoot, "nonexistent-tool")
	outsideTool := filepath.Join(os.TempDir(), "outside-tool-"+time.Now().Format("150405.000"))
	inputRoot := t.TempDir()
	insideInput := filepath.Join(inputRoot, "rules.json")
	if err := os.WriteFile(insideInput, []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	moduleRoot := t.TempDir()
	moduleInside := filepath.Join(moduleRoot, "depreach")

	t.Setenv("OPENSCA_TOOL_ROOTS", toolsRoot)
	t.Setenv("OPENSCA_INPUT_ROOTS", inputRoot)
	t.Setenv("OPENSCA_MODULE_ROOTS", moduleRoot)

	if err := ValidateRequestPaths(map[string]any{"trivy_path": toolPath, "custom_rules_path": insideInput, "depreach_path": moduleInside}); err != nil {
		t.Fatalf("合法路径被拒绝: %v", err)
	}
	if err := ValidateRequestPaths(map[string]any{}); err != nil {
		t.Fatalf("空请求应通过: %v", err)
	}
	cases := []struct {
		name    string
		request map[string]any
		wantSub string
	}{
		{"relative tool", map[string]any{"trivy_path": "trivy"}, "必须是绝对路径"},
		{"tool outside roots", map[string]any{"trivy_path": outsideTool}, "不在允许的工具目录内"},
		{"tool missing", map[string]any{"trivy_path": missingTool}, "不是已存在的文件"},
		{"input outside roots", map[string]any{"custom_rules_path": outsideTool}, "不在允许的输入目录内"},
		{"input relative", map[string]any{"cn_vuln_db": "rules/cn.json"}, "必须是绝对路径"},
		{"module outside roots", map[string]any{"depreach_path": filepath.Join(inputRoot, "dep")}, "不在允许的模块根目录内"},
		{"semgrep remote url", map[string]any{"semgrep_config": "https://evil.example/rules.yml"}, "不接受远程 URL"},
		{"semgrep outside input", map[string]any{"semgrep_config": outsideTool}, "不在允许的输入目录内"},
	}
	for _, tc := range cases {
		err := ValidateRequestPaths(tc.request)
		if err == nil {
			t.Errorf("%s: 应被拒绝", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("%s: error = %q, want contains %q", tc.name, err.Error(), tc.wantSub)
		}
	}
	if err := ValidateRequestPaths(map[string]any{"semgrep_config": "auto"}); err != nil {
		t.Errorf("semgrep_config=auto 应通过: %v", err)
	}
}

func TestCleanOutputPrefix(t *testing.T) {
	cases := map[string]string{
		"scans/1/biz":     "scans/1/biz",
		"/scans//1/biz/":  "scans/1/biz",
		"scans\\1\\biz":   "scans/1/biz",
		"./scans/./1/biz": "scans/1/biz",
	}
	for in, want := range cases {
		got, err := cleanOutputPrefix(in)
		if err != nil || got != want {
			t.Errorf("cleanOutputPrefix(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := cleanOutputPrefix("scans/../escape"); err == nil || !strings.Contains(err.Error(), "output_prefix 非法") {
		t.Errorf("含 .. 的前缀应被拒绝: %v", err)
	}
	if _, err := cleanOutputPrefix("  "); err == nil {
		t.Error("空前缀应报错")
	}
}

func TestScanRunner_EndToEnd_ZipInput(t *testing.T) {
	binDir := buildFakeEngines(t)
	inputsDir := absPath(t, "..", "scan", "testdata", "inputs")
	rulesDir := absPath(t, "..", "scan", "testdata", "rules")
	artifactsRoot := t.TempDir()
	store, err := artifacts.NewLocalStore(artifactsRoot)
	if err != nil {
		t.Fatal(err)
	}
	// 输入：zip 内单顶层目录 demo/
	writeZip(t, filepath.Join(artifactsRoot, "inputs", "demo.zip"), map[string]string{
		"demo/package.json":             `{"name":"demo"}`,
		"demo/src/app.py":               "print('hi')\n",
		"demo/.github/workflows/ci.yml": "name: ci\non: [push]\n",
	})
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)
	t.Setenv("OPENSCA_TOOL_ROOTS", binDir)
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPENSCA_MODULE_ROOTS", t.TempDir())
	t.Setenv("OPEN_SCA_CLI_PATH", "")
	t.Setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "")

	exe := testExe()
	request := map[string]any{
		"business_task_id":      "biz-1",
		"project_id":            "42",
		"project_name":          "demo",
		"input_object_key":      "inputs/demo.zip",
		"output_prefix":         "scans/42/biz-1",
		"formats":               []any{"json", "cyclonedx"},
		"trivy_path":            filepath.Join(binDir, "trivy"+exe),
		"trivy_scan_type":       "fs",
		"semgrep_path":          filepath.Join(binDir, "semgrep"+exe),
		"semgrep_config":        "auto",
		"osvscanner_path":       filepath.Join(binDir, "osv-scanner"+exe),
		"zizmor_path":           filepath.Join(binDir, "zizmor"+exe),
		"enable_cicd_check":     true,
		"enable_cn_vuln":        true,
		"enable_malicious":      true,
		"enable_source_risk":    true,
		"enable_version_policy": true,
		"enable_license_check":  true,
		"enable_compliance":     true,
		"enable_summary":        true,
		"dedup_strategy":        "standard",
	}

	var mu sync.Mutex
	progressEvents := []int{}
	progress := func(percent int, message string) {
		mu.Lock()
		defer mu.Unlock()
		progressEvents = append(progressEvents, percent)
	}
	runner := &ScanRunner{Store: store, RulesDir: rulesDir}
	res, err := runner.Run(context.Background(), request, progress)
	if err != nil {
		t.Fatalf("扫描任务失败: %v", err)
	}

	// summary
	if res.Summary["overall_score"] != 68.36 || res.Summary["overall_level"] != "High" {
		t.Errorf("summary 评分不符: %v / %v", res.Summary["overall_score"], res.Summary["overall_level"])
	}
	if res.Summary["total_components"] != 7 || res.Summary["total_findings"] != 29 {
		t.Errorf("summary 规模不符: %v / %v", res.Summary["total_components"], res.Summary["total_findings"])
	}
	// engine_coverage 是 []scan.StageSummary，序列化后必须为对象数组（Spring 复测门禁依赖）
	rawSummary, err := json.Marshal(res.Summary)
	if err != nil {
		t.Fatalf("summary 无法序列化: %v", err)
	}
	var summaryMap map[string]any
	_ = json.Unmarshal(rawSummary, &summaryMap)
	covList, _ := summaryMap["engine_coverage"].([]any)
	if len(covList) != 18 {
		t.Errorf("engine_coverage 阶段数 = %d, want 18", len(covList))
	}
	ranStages := 0
	for _, item := range covList {
		if m, ok := item.(map[string]any); ok && m["ran"] == true {
			ranStages++
		}
	}
	if ranStages < 4 {
		t.Errorf("应有 trivy/semgrep/osvscanner/zizmor 等阶段运行，实际 ran=true 阶段数=%d", ranStages)
	}

	// 对象键
	if res.ResultObjectKey != "scans/42/biz-1/result.json" {
		t.Errorf("ResultObjectKey = %q", res.ResultObjectKey)
	}
	keySet := map[string]bool{}
	for _, k := range res.ReportObjectKeys {
		keySet[k] = true
	}
	for _, want := range []string{
		"scans/42/biz-1/result.json",
		"scans/42/biz-1/report.json",
		"scans/42/biz-1/demo_json.json",
		"scans/42/biz-1/demo_sbom.json",
	} {
		if !keySet[want] {
			t.Errorf("report_object_keys 缺少 %s: %v", want, res.ReportObjectKeys)
		}
	}

	// report.json 内容（Spring 入库读取的明细）
	reportRaw, err := os.ReadFile(filepath.Join(artifactsRoot, "scans", "42", "biz-1", "report.json"))
	if err != nil {
		t.Fatalf("读取已上传 report.json 失败: %v", err)
	}
	var report map[string]any
	if err := json.Unmarshal(reportRaw, &report); err != nil {
		t.Fatal(err)
	}
	if findings, _ := report["findings"].([]any); len(findings) != 29 {
		t.Errorf("report.json findings = %d, want 29", len(findings))
	}
	if comps, _ := report["components"].([]any); len(comps) != 7 {
		t.Errorf("report.json components = %d, want 7", len(comps))
	}
	if summary, _ := report["summary"].(map[string]any); summary["overall_level"] != "High" {
		t.Errorf("report.json overall_level 不符: %v", summary["overall_level"])
	}
	// enable_compliance=true → report.json 的 compliance_results 含 dengbao_general 71 项
	if comp, _ := report["compliance_results"].([]any); len(comp) != 71 {
		t.Errorf("report.json compliance_results = %d, want 71", len(comp))
	}
	// enable_summary=true → report.json 的 executive_summary 为模板摘要
	if es, ok := report["executive_summary"].(map[string]any); !ok || es["summarySource"] != "template" || es["promptVersion"] != "v2" {
		t.Errorf("report.json executive_summary 不符: %v", report["executive_summary"])
	} else if top, _ := es["top_risks"].([]any); len(top) != 3 {
		t.Errorf("executive_summary.top_risks = %d, want 3", len(top))
	}

	// result.json 内容
	resultRaw, err := os.ReadFile(filepath.Join(artifactsRoot, "scans", "42", "biz-1", "result.json"))
	if err != nil {
		t.Fatalf("读取已上传 result.json 失败: %v", err)
	}
	var result map[string]any
	if err := json.Unmarshal(resultRaw, &result); err != nil {
		t.Fatal(err)
	}
	if result["business_task_id"] != "biz-1" || result["project_id"] != "42" || result["project_name"] != "demo" ||
		result["overall_score"].(float64) != 68.36 || result["overall_level"] != "High" ||
		result["total_components"].(float64) != 7 || result["total_findings"].(float64) != 29 {
		t.Errorf("result.json 内容不符: %v", result)
	}

	// 进度：单调不降且覆盖上传阶段
	mu.Lock()
	defer mu.Unlock()
	if len(progressEvents) == 0 {
		t.Fatal("未上报任何进度")
	}
	for i := 1; i < len(progressEvents); i++ {
		if progressEvents[i] < progressEvents[i-1] {
			t.Errorf("进度回退: %v", progressEvents)
			break
		}
	}
	sawUpload := false
	for _, p := range progressEvents {
		if p == 98 {
			sawUpload = true
		}
	}
	if !sawUpload {
		t.Errorf("缺少产物上传进度事件: %v", progressEvents)
	}
}

func TestScanRunner_EnabledEnginesFiltersStages(t *testing.T) {
	binDir := buildFakeEngines(t)
	inputsDir := absPath(t, "..", "scan", "testdata", "inputs")
	rulesDir := absPath(t, "..", "scan", "testdata", "rules")
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	writeZip(t, filepath.Join(artifactsRoot, "inputs", "demo.zip"), map[string]string{
		"demo/.github/workflows/ci.yml": "name: ci\n",
	})
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)
	t.Setenv("OPENSCA_TOOL_ROOTS", binDir)
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPEN_SCA_CLI_PATH", "")
	exe := testExe()
	runner := &ScanRunner{Store: store, RulesDir: rulesDir}
	res, err := runner.Run(context.Background(), map[string]any{
		"business_task_id": "b1", "input_object_key": "inputs/demo.zip", "output_prefix": "out/b1",
		"formats": []any{"json"}, "enabled_engines": []any{"trivy"},
		"trivy_path": filepath.Join(binDir, "trivy"+exe), "semgrep_path": filepath.Join(binDir, "semgrep"+exe),
		"osvscanner_path": filepath.Join(binDir, "osv-scanner"+exe), "zizmor_path": filepath.Join(binDir, "zizmor"+exe),
		"enable_cicd_check": true,
	}, nil)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	raw, _ := json.Marshal(res.Summary)
	var summary map[string]any
	_ = json.Unmarshal(raw, &summary)
	stages := map[string]map[string]any{}
	for _, item := range summary["engine_coverage"].([]any) {
		m := item.(map[string]any)
		stages[m["stage"].(string)] = m
	}
	if stages["trivy"]["ran"] != true {
		t.Errorf("trivy 应运行: %v", stages["trivy"])
	}
	for _, stage := range []string{"semgrep", "osvscanner", "zizmor"} {
		if stages[stage]["ran"] == true || stages[stage]["error"] != "未启用" {
			t.Errorf("被 enabled_engines 排除的 %s 应报未启用: %v", stage, stages[stage])
		}
	}
}

// TestScanRunner_LocalLicenseResolvedBeforeRules 验证许可证前置补全：zip 内
// node_modules/left-pad/LICENSE（MIT）→ 规则执行前已回填 license_spdx_id，
// 因此左补丁不再产生“未声明许可证” info，且组件报告携带 MIT。
func TestScanRunner_LocalLicenseResolvedBeforeRules(t *testing.T) {
	binDir := buildFakeEngines(t)
	inputsDir := absPath(t, "..", "scan", "testdata", "inputs")
	rulesDir := absPath(t, "..", "scan", "testdata", "rules")
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	writeZip(t, filepath.Join(artifactsRoot, "inputs", "demo.zip"), map[string]string{
		"demo/.github/workflows/ci.yml":      "name: ci\n",
		"demo/node_modules/left-pad/LICENSE": "MIT License\nPermission is hereby granted, free of charge",
	})
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)
	t.Setenv("OPENSCA_TOOL_ROOTS", binDir)
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPEN_SCA_CLI_PATH", "")
	exe := testExe()
	runner := &ScanRunner{Store: store, RulesDir: rulesDir}
	res, err := runner.Run(context.Background(), map[string]any{
		"business_task_id": "biz-lic", "project_id": "7", "project_name": "demo",
		"input_object_key": "inputs/demo.zip", "output_prefix": "out/lic",
		"formats":           []any{"json"},
		"trivy_path":        filepath.Join(binDir, "trivy"+exe),
		"semgrep_path":      filepath.Join(binDir, "semgrep"+exe),
		"osvscanner_path":   filepath.Join(binDir, "osv-scanner"+exe),
		"zizmor_path":       filepath.Join(binDir, "zizmor"+exe),
		"enable_cicd_check": true,
	}, nil)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	// fake trivy 依赖文档：log4j-core(2.14.1) / lodash / canvas / requests / requesrs / left-pad / emptyver
	// 其中 left-pad 从本地 LICENSE 回填 MIT（permissive）→ 不再产生“未声明许可证”info：29 -> 28
	if res.Summary["total_findings"] != 28 {
		t.Errorf("total_findings = %v, want 28（left-pad 已识别 MIT，不再报未声明）", res.Summary["total_findings"])
	}
	raw, err := os.ReadFile(filepath.Join(artifactsRoot, "out", "lic", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	foundLeftPad := false
	for _, item := range report["components"].([]any) {
		comp := item.(map[string]any)
		if comp["name"] == "left-pad" {
			foundLeftPad = true
			if comp["license_spdx_id"] != "MIT" || comp["license_name"] != "MIT" {
				t.Errorf("left-pad 许可证未回填: %v / %v", comp["license_spdx_id"], comp["license_name"])
			}
		}
		if comp["name"] == "requests" && comp["license_spdx_id"] != "" {
			t.Errorf("无证据组件不应猜许可证: %v", comp["license_spdx_id"])
		}
	}
	if !foundLeftPad {
		t.Fatal("report.json 缺少 left-pad 组件")
	}
	for _, f := range report["findings"].([]any) {
		fm := f.(map[string]any)
		if fm["rule_id"] == "LICENSE_CHECK_001" && fm["component_name"] == "left-pad" {
			t.Errorf("left-pad 已识别 MIT 不应再有 LICENSE_CHECK_001: %v", fm)
		}
	}
}

func TestScanRunner_ZipSlipRejected(t *testing.T) {
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	writeZip(t, filepath.Join(artifactsRoot, "inputs", "evil.zip"), map[string]string{
		"../evil.txt": "pwned",
	})
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPENSCA_TOOL_ROOTS", t.TempDir())
	runner := &ScanRunner{Store: store}
	_, err := runner.Run(context.Background(), map[string]any{
		"business_task_id": "b1", "input_object_key": "inputs/evil.zip", "output_prefix": "out/b1",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "Unsafe zip member path") {
		t.Fatalf("zip-slip 应被拒绝，得到: %v", err)
	}
}

func TestExtractArchive_7zAndTraversal(t *testing.T) {
	const normal7z = `N3q8ryccAAQX596aZwAAAAAAAAAUAAAAAAAAAC6SHucBAAhoZWxsbyA3egoA4ABYAFJdAACBMweuD86xsaEJCpAPXnG54Cm1ZB28oOI/wxbOHGD8RDh3MrkPGKZSYqwZisrdwoynwII3fwj9XiCQq1fyaywYQXcJ+aTZEq9/Wt0V8LwAAAAAFwYNAQlaAAcLAQABISEBGAxZAAA=`
	const traversal7z = `N3q8ryccAASbLSJlZQAAAAAAAAAUAAAAAAAAAAY5RckBAARldmlsCgDgAFwAVF0AAIEzB64P4OxyY2JL5uxbXUyoi6d6oQAlIo8pjQtCjK7l824M92Aklq3EW3E25gBCmFBAWEmlM8SFiam21Oa32Ea93IZ30M6geQQ2jmXe8Tcch4AAABcGCQEJXAAHCwEAASEhARgMXQAA`

	normalRaw, _ := base64.StdEncoding.DecodeString(normal7z)
	dir := t.TempDir()
	normalPath := filepath.Join(dir, "normal.7z")
	if err := os.WriteFile(normalPath, normalRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	project, err := extractArchive(normalPath, filepath.Join(dir, "unpacked"))
	if err != nil {
		t.Fatalf("7z extract: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(project, "hello.txt"))
	if err != nil || string(body) != "hello 7z\n" {
		t.Fatalf("7z content = %q, err=%v", body, err)
	}

	badRaw, _ := base64.StdEncoding.DecodeString(traversal7z)
	badPath := filepath.Join(dir, "traversal.7z")
	if err := os.WriteFile(badPath, badRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = extractArchive(badPath, filepath.Join(dir, "evil"))
	if err == nil || !strings.Contains(err.Error(), "Unsafe 7z member path") {
		t.Fatalf("7z-slip should be rejected, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "evil.txt")); statErr == nil {
		t.Fatal("7z traversal wrote outside destination")
	}
}

func TestScanRunner_Rejects7zAndMissingInput(t *testing.T) {
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	os.MkdirAll(filepath.Join(artifactsRoot, "inputs"), 0o755)
	if err := os.WriteFile(filepath.Join(artifactsRoot, "inputs", "a.7z"), []byte("not-7z"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPENSCA_TOOL_ROOTS", t.TempDir())
	runner := &ScanRunner{Store: store}
	_, err := runner.Run(context.Background(), map[string]any{
		"business_task_id": "b1", "input_object_key": "inputs/a.7z", "output_prefix": "out/b1",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "7z") {
		t.Errorf("7z 应如实报错: %v", err)
	}
	_, err = runner.Run(context.Background(), map[string]any{
		"business_task_id": "b1", "output_prefix": "out/b1",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "缺少输入") {
		t.Errorf("缺少输入应报错: %v", err)
	}
}

func TestScanRunner_UnsupportedFeaturesFailFast(t *testing.T) {
	artifactsRoot := t.TempDir()
	store, _ := artifacts.NewLocalStore(artifactsRoot)
	t.Setenv("OPENSCA_INPUT_ROOTS", artifactsRoot)
	t.Setenv("OPENSCA_TOOL_ROOTS", t.TempDir())
	t.Setenv("OPENSCA_MODULE_ROOTS", t.TempDir())
	runner := &ScanRunner{Store: store}
	base := func() map[string]any {
		return map[string]any{
			"business_task_id": "b1", "input_object_key": "in/x.zip", "output_prefix": "out/b1",
		}
	}
	cases := []struct {
		name string
		edit func(m map[string]any)
		want string
	}{
		{"output prefix traversal", func(m map[string]any) { m["output_prefix"] = "out/../escape" }, "output_prefix 非法"},
		{"empty formats", func(m map[string]any) { m["formats"] = []any{} }, "至少指定一种输出格式"},
		{"invalid enabled engines", func(m map[string]any) { m["enabled_engines"] = []any{"nope"} }, "未知的扫描引擎"},
	}
	for _, tc := range cases {
		req := base()
		tc.edit(req)
		// 拒绝应发生在读取输入之前：输入对象不存在不应成为首个错误
		_, err := runner.Run(context.Background(), req, nil)
		if err == nil {
			t.Errorf("%s: 应 fail-fast", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %q, want contains %q", tc.name, err.Error(), tc.want)
		}
	}
}

func TestScanRunner_RepoURLBlocked(t *testing.T) {
	store, _ := artifacts.NewLocalStore(t.TempDir())
	t.Setenv("OPENSCA_TOOL_ROOTS", t.TempDir())
	t.Setenv("OPENSCA_INPUT_ROOTS", t.TempDir())
	runner := &ScanRunner{Store: store, AllowedOutboundHosts: []string{}}
	for _, repoURL := range []string{"http://127.0.0.1/x.git", "http://localhost/x.git", "ftp://example.com/x.git"} {
		_, err := runner.Run(context.Background(), map[string]any{
			"business_task_id": "b1", "repo_url": repoURL, "output_prefix": "out/b1",
		}, nil)
		if err == nil {
			t.Errorf("repo_url %q 应被出站护栏拒绝", repoURL)
		}
	}
}

func TestScanRunner_SwaggerAccessorEnvGitEnv(t *testing.T) {
	t.Setenv("OPENSCA_SCM_TOKEN", "env-token")
	t.Setenv("OPENSCA_SCM_USERNAME", "env-user")
	t.Setenv("GIT_CONFIG_COUNT", "9")
	httpEnv := gitEnv("http://example.com/r.git", "", "")
	for _, kv := range httpEnv {
		if strings.HasPrefix(kv, "GIT_CONFIG_") && strings.Contains(kv, "Authorization") {
			t.Errorf("非 https 不应注入凭据: %v", httpEnv)
		}
		if kv == "GIT_CONFIG_COUNT=9" {
			t.Errorf("应清理宿主 GIT_CONFIG_* 环境: %v", httpEnv)
		}
	}
	foundPrompt := false
	for _, kv := range httpEnv {
		if kv == "GIT_TERMINAL_PROMPT=0" {
			foundPrompt = true
		}
	}
	if !foundPrompt {
		t.Errorf("缺少 GIT_TERMINAL_PROMPT=0: %v", httpEnv)
	}
	httpsEnv := gitEnv("https://example.com/r.git", "", "")
	wantHeader := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("env-user:env-token"))
	foundHeader := false
	countOne := false
	for _, kv := range httpsEnv {
		if kv == "GIT_CONFIG_VALUE_0="+wantHeader {
			foundHeader = true
		}
		if kv == "GIT_CONFIG_COUNT=1" {
			countOne = true
		}
	}
	if !foundHeader || !countOne {
		t.Errorf("https 应通过 GIT_CONFIG_* 注入 Basic 头: %v", httpsEnv)
	}
	if strings.Contains(strings.Join(httpsEnv, " "), "https://env-user:env-token") {
		t.Error("凭据不得出现在 URL/argv 中")
	}
}

func TestExtractArchive_ZipTarAndSafety(t *testing.T) {
	dir := t.TempDir()

	// zip：单顶层目录 → 返回该目录
	zipPath := filepath.Join(dir, "a.zip")
	writeZip(t, zipPath, map[string]string{"top/a.txt": "hello", "top/sub/b.txt": "world"})
	out, err := extractArchive(zipPath, filepath.Join(dir, "zout"))
	if err != nil {
		t.Fatalf("zip 解包失败: %v", err)
	}
	if filepath.Base(out) != "top" {
		t.Errorf("单顶层目录应返回该目录，得到 %q", out)
	}
	if data, _ := os.ReadFile(filepath.Join(out, "a.txt")); string(data) != "hello" {
		t.Errorf("解包内容不符: %q", data)
	}

	// jar 按 zip 处理
	jarPath := filepath.Join(dir, "lib.jar")
	writeZip(t, jarPath, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"})
	if out, err := extractArchive(jarPath, filepath.Join(dir, "jout")); err != nil || filepath.Base(out) != "META-INF" {
		// META-INF 是单顶层目录 → 返回它
		t.Errorf("jar 解包不符: %q %v", out, err)
	}

	// tar.gz
	tgzPath := filepath.Join(dir, "b.tgz")
	if err := writeTarGz(tgzPath, map[string]string{"proj/x.txt": "tar-data"}); err != nil {
		t.Fatal(err)
	}
	out, err = extractArchive(tgzPath, filepath.Join(dir, "tout"))
	if err != nil {
		t.Fatalf("tar.gz 解包失败: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(out, "x.txt")); string(data) != "tar-data" {
		t.Errorf("tar.gz 解包内容不符: %q", data)
	}

	// 裸 gzip（非 tar）→ 回落为原始文件
	gzPath := filepath.Join(dir, "c.gz")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	gw.Write([]byte("plain gzip content"))
	gw.Close()
	os.WriteFile(gzPath, gzBuf.Bytes(), 0o644)
	if out, err := extractArchive(gzPath, filepath.Join(dir, "gzout")); err != nil || out != gzPath {
		t.Errorf("裸 gzip 应回落为原始文件: %q %v", out, err)
	}

	// tar 路径穿越
	evilTar := filepath.Join(dir, "evil.tar")
	if err := writeTar(evilTar, map[string]string{"../evil.txt": "x"}, tar.TypeReg); err != nil {
		t.Fatal(err)
	}
	if _, err := extractArchive(evilTar, filepath.Join(dir, "eout")); err == nil || !strings.Contains(err.Error(), "Unsafe tar member path") {
		t.Errorf("tar 路径穿越应被拒绝: %v", err)
	}

	// tar 符号链接
	symTar := filepath.Join(dir, "sym.tar")
	if err := writeTar(symTar, map[string]string{"link": "/etc/passwd"}, tar.TypeSymlink); err != nil {
		t.Fatal(err)
	}
	if _, err := extractArchive(symTar, filepath.Join(dir, "sout")); err == nil || !strings.Contains(err.Error(), "Unsafe tar member path") {
		t.Errorf("tar 符号链接应被拒绝: %v", err)
	}

	// 空 zip
	emptyZip := filepath.Join(dir, "empty.zip")
	writeZip(t, emptyZip, map[string]string{})
	if _, err := extractArchive(emptyZip, filepath.Join(dir, "emptyout")); err == nil || !strings.Contains(err.Error(), "制品解压后为空") {
		t.Errorf("空制品应报错: %v", err)
	}

	// 坏 zip
	badZip := filepath.Join(dir, "bad.zip")
	os.WriteFile(badZip, []byte("not a zip"), 0o644)
	if _, err := extractArchive(badZip, filepath.Join(dir, "badout")); err == nil || !strings.Contains(err.Error(), "不是有效的 zip 包") {
		t.Errorf("坏 zip 应报错: %v", err)
	}
}

func writeTarGz(path string, entries map[string]string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()
	for name, content := range entries {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			return err
		}
	}
	return nil
}

func writeTar(path string, entries map[string]string, typeflag byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	defer tw.Close()
	for name, target := range entries {
		hdr := &tar.Header{Name: name, Mode: 0o777, Typeflag: typeflag}
		if typeflag == tar.TypeReg {
			hdr.Size = int64(len(target))
		} else {
			hdr.Linkname = target
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(target)); err != nil {
				return err
			}
		}
	}
	return nil
}

// offlineLicenseEnv 把许可证补全切到离线（无镜像/无快照），避免单测访问公网注册表。
func offlineLicenseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("OPENSCA_NETWORK_MODE", "offline")
	t.Setenv("OPENSCA_LICENSE_SNAPSHOT", "")
	t.Setenv("OPENSCA_NPM_REGISTRY", "")
	t.Setenv("OPENSCA_PYPI_MIRROR", "")
	t.Setenv("OPENSCA_MAVEN_MIRROR", "")
	t.Setenv("OPENSCA_LIBPACK_ROOT", "")
}
