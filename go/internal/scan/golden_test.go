package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestGolden_PythonParity 是 Phase 2 的核心验收：同一组夹具（依赖文档 + trivy/
// semgrep/osv-scanner/zizmor 输出 + 规则库）分别由 Go 扫描核心与 Python
// opensca_scanner 处理后，报告 JSON（除 scan_time / detector_status）必须逐字段一致。
//
// golden_expected.json 由 testdata/gen_golden.py 生成（Python 版）。
func TestGolden_PythonParity(t *testing.T) {
	goldenPath := filepath.Join("testdata", "golden_expected.json")
	wantRaw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("读取 golden 失败: %v", err)
	}
	var want map[string]any
	if err := json.Unmarshal(wantRaw, &want); err != nil {
		t.Fatalf("解析 golden 失败: %v", err)
	}

	binDir := buildFakeEngines(t)
	inputsDir, err := filepath.Abs(filepath.Join("testdata", "inputs"))
	if err != nil {
		t.Fatalf("计算 inputs 路径失败: %v", err)
	}
	t.Setenv("OPENSCA_FAKE_INPUTS", inputsDir)
	offlineLicenseEnv(t)

	outDir := t.TempDir()
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	fixedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := Config{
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
		DedupStrategy:   "standard",
		Now:             func() time.Time { return fixedNow },
	}
	scanner := &Scanner{Config: cfg}
	report, err := scanner.Run(context.Background())
	if err != nil {
		t.Fatalf("Go 扫描失败: %v", err)
	}

	// 防止夹具被误改成空：先断言核心规模与决策值。
	if report.TotalComponents != 7 || len(report.AllFindings) != 29 {
		t.Fatalf("扫描结果规模异常: components=%d findings=%d (want 7/29)", report.TotalComponents, len(report.AllFindings))
	}
	if report.OverallScore != 68.36 || report.OverallLevel != "High" {
		t.Fatalf("综合评分异常: %.2f/%s (want 68.36/High)", report.OverallScore, report.OverallLevel)
	}

	// 断言 engine_coverage 语义（JSON 报告不含该字段，单独校验）。
	wantStageRan := map[string]bool{
		"trivy": true, "semgrep": true, "osvscanner": true, "zizmor": true,
		"versionPolicy": true, "cnVuln": true, "dast_precheck": false,
	}
	gotStages := map[string]StageSummary{}
	for _, s := range report.EngineCoverage {
		gotStages[s.Stage] = s
	}
	for stage, shouldRun := range wantStageRan {
		entry, ok := gotStages[stage]
		if !ok {
			t.Fatalf("engine_coverage 缺少阶段 %s", stage)
		}
		if entry.Ran != shouldRun {
			t.Errorf("engine_coverage[%s].ran = %v, want %v (error=%q)", stage, entry.Ran, shouldRun, entry.Error)
		}
	}
	if len(report.EngineCoverage) != 18 {
		t.Errorf("engine_coverage 阶段数 = %d, want 18（与 Python build_default_stages 一致）", len(report.EngineCoverage))
	}

	reportPath := filepath.Join(outDir, "project_json.json")
	gotRaw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("读取 Go 报告失败: %v", err)
	}
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(goldenPath, gotRaw, 0o644); err != nil {
			t.Fatalf("更新 golden 失败: %v", err)
		}
		return
	}
	var got map[string]any
	if err := json.Unmarshal(gotRaw, &got); err != nil {
		t.Fatalf("解析 Go 报告失败: %v", err)
	}

	// scan_time 为运行时刻、detector_status 含文件 mtime（环境相关），不参与逐字段对比。
	delete(want, "scan_time")
	delete(got, "scan_time")
	delete(want, "detector_status")
	delete(got, "detector_status")

	if reflect.DeepEqual(want, got) {
		return
	}
	diffs := []string{}
	diffAny("$", want, got, &diffs)
	if len(diffs) > 60 {
		diffs = append(diffs[:60], fmt.Sprintf("... 其余 %d 处差异省略", len(diffs)-60))
	}
	t.Fatalf("Go 报告与 Python golden 不一致（%d 处）：\n%s", len(diffs), strings.Join(diffs, "\n"))
}

func diffAny(path string, want, got any, diffs *[]string) {
	if len(*diffs) > 200 {
		return
	}
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			*diffs = append(*diffs, fmt.Sprintf("%s: 类型不一致 want=object got=%T", path, got))
			return
		}
		keys := map[string]bool{}
		for k := range w {
			keys[k] = true
		}
		for k := range g {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			wv, wok := w[k]
			gv, gok := g[k]
			if !wok {
				*diffs = append(*diffs, fmt.Sprintf("%s.%s: Go 多出字段 = %s", path, k, shortJSON(gv)))
				continue
			}
			if !gok {
				*diffs = append(*diffs, fmt.Sprintf("%s.%s: Go 缺少字段 (want=%s)", path, k, shortJSON(wv)))
				continue
			}
			diffAny(path+"."+k, wv, gv, diffs)
		}
	case []any:
		g, ok := got.([]any)
		if !ok {
			*diffs = append(*diffs, fmt.Sprintf("%s: 类型不一致 want=array got=%T", path, got))
			return
		}
		if len(w) != len(g) {
			*diffs = append(*diffs, fmt.Sprintf("%s: 数组长度 want=%d got=%d", path, len(w), len(g)))
		}
		n := len(w)
		if len(g) < n {
			n = len(g)
		}
		for i := 0; i < n; i++ {
			diffAny(fmt.Sprintf("%s[%d]", path, i), w[i], g[i], diffs)
		}
	default:
		if !reflect.DeepEqual(want, got) {
			*diffs = append(*diffs, fmt.Sprintf("%s: want=%s got=%s", path, shortJSON(want), shortJSON(got)))
		}
	}
}

func shortJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	s := string(b)
	if len(s) > 220 {
		return s[:220] + "…"
	}
	return s
}

var (
	fakeEngineOnce sync.Once
	fakeEngineDir  string
	fakeEngineErr  error
)

// buildFakeEngines 构建一次假引擎二进制并复制成 trivy/semgrep/osv-scanner/zizmor。
func buildFakeEngines(t *testing.T) string {
	t.Helper()
	fakeEngineOnce.Do(func() {
		dir, err := os.MkdirTemp("", "opensca-fake-engines-")
		if err != nil {
			fakeEngineErr = err
			return
		}
		exe := ""
		if runtime.GOOS == "windows" {
			exe = ".exe"
		}
		baseBin := filepath.Join(dir, "fakeengine"+exe)
		cmd := exec.Command("go", "build", "-o", baseBin, "./testdata/fakeengine")
		if out, err := cmd.CombinedOutput(); err != nil {
			fakeEngineErr = fmt.Errorf("构建假引擎失败: %v\n%s", err, string(out))
			return
		}
		data, err := os.ReadFile(baseBin)
		if err != nil {
			fakeEngineErr = err
			return
		}
		for _, name := range []string{"trivy", "semgrep", "osv-scanner", "zizmor", "opensca-cli"} {
			if err := os.WriteFile(filepath.Join(dir, name+exe), data, 0o755); err != nil {
				fakeEngineErr = err
				return
			}
		}
		fakeEngineDir = dir
	})
	if fakeEngineErr != nil {
		t.Fatalf("准备假引擎失败: %v", fakeEngineErr)
	}
	return fakeEngineDir
}
