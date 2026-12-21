package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseIASTReport(t *testing.T) {
	// 顶层 dict（findings 列表）
	dictReport := `{"findings":[
		{"id":"IAST-1","title":"SQLi","description":"d","severity":"HIGH","endpoint":"/api/users","file_path":"src/a.py","evidence":{"param":"id"}},
		{"rule_id":"IAST-2","name":"XSS","severity":"中危","url":"/api/x","path":"src/b.js","source":"custom-iast"},
		{"severity":"weird"},
		"not-a-dict"
	]}`
	items := ParseIASTReport([]byte(dictReport))
	if len(items) != 3 {
		t.Fatalf("items = %d, want 3", len(items))
	}
	first := items[0]
	if first["id"] != "IAST-1" || first["title"] != "SQLi" || first["severity"] != "high" ||
		first["endpoint"] != "/api/users" || first["file_path"] != "src/a.py" ||
		first["category"] != "runtime_security" || first["source"] != "iast" {
		t.Errorf("第一条解析不符: %v", first)
	}
	if ev, ok := first["evidence"].(map[string]any); !ok || ev["param"] != "id" {
		t.Errorf("evidence 不符: %v", first["evidence"])
	}
	second := items[1]
	if second["id"] != "IAST-2" || second["title"] != "XSS" || second["severity"] != "medium" ||
		second["endpoint"] != "/api/x" || second["file_path"] != "src/b.js" || second["source"] != "custom-iast" {
		t.Errorf("第二条解析不符: %v", second)
	}
	third := items[2]
	if third["id"] != "IAST-UNKNOWN" || third["title"] != "IAST runtime finding" || third["severity"] != "medium" {
		t.Errorf("缺省字段回退不符: %v", third)
	}

	// 顶层数组
	listItems := ParseIASTReport([]byte(`[{"id":"IAST-L","severity":"critical"}]`))
	if len(listItems) != 1 || listItems[0]["severity"] != "critical" {
		t.Errorf("顶层数组解析不符: %v", listItems)
	}
	// 坏 JSON → 空
	if got := ParseIASTReport([]byte("{broken")); len(got) != 0 {
		t.Errorf("坏 JSON 应返回空: %v", got)
	}
}

func TestRunIASTScan_ReportAndBuiltin(t *testing.T) {
	dir := t.TempDir()
	// 运行期报告优先
	reportPath := filepath.Join(dir, "iast-report.json")
	writeFile(t, reportPath, `[{"id":"IAST-R1","severity":"high","title":"RCE","file_path":"app.py"}]`)
	items, degradation := RunIASTScan(dir, reportPath)
	if degradation != "" || len(items) != 1 || items[0]["id"] != "IAST-R1" {
		t.Fatalf("报告接入结果不符: items=%v degradation=%q", items, degradation)
	}

	// 未提供报告 → 内置启发式 + 降级
	proj := filepath.Join(dir, "proj")
	writeFile(t, filepath.Join(proj, "config.yaml"), "debug: false\nDEBUG = TRUE\n")
	writeFile(t, filepath.Join(proj, "app.py"), "app.run(debug=True)\nflask_debug=True\n")
	writeFile(t, filepath.Join(proj, "node_modules", "x.js"), "debug=true\n")
	writeFile(t, filepath.Join(proj, "readme.bin"), "debug=true\n")
	items, degradation = RunIASTScan(proj, "")
	if degradation == "" || !strings.Contains(degradation, "未提供 IAST 运行期报告") {
		t.Errorf("缺少降级说明: %q", degradation)
	}
	byID := map[string][]map[string]any{}
	for _, it := range items {
		byID[getStr(it, "id", "")] = append(byID[getStr(it, "id", "")], it)
	}
	// config.yaml: "DEBUG = TRUE" 含 "debug = true" → RUNTIME-DEBUG；app.py 含 debug=true → RUNTIME-DEBUG
	if len(byID["IAST-RUNTIME-DEBUG"]) != 2 {
		t.Errorf("IAST-RUNTIME-DEBUG = %d, want 2 (config.yaml + app.py; node_modules 忽略): %v", len(byID["IAST-RUNTIME-DEBUG"]), items)
	}
	if len(byID["IAST-FLASK-DEBUG"]) != 1 {
		t.Errorf("IAST-FLASK-DEBUG = %d, want 1 (app.py)", len(byID["IAST-FLASK-DEBUG"]))
	}
	fd := byID["IAST-FLASK-DEBUG"][0]
	if fd["severity"] != "high" || fd["source"] != "iast-heuristic" || fd["confidence"] != "low" {
		t.Errorf("flask finding 字段不符: %v", fd)
	}
	for _, it := range items {
		if strings.Contains(getStr(it, "file_path", ""), "node_modules") || strings.HasSuffix(getStr(it, "file_path", ""), "readme.bin") {
			t.Errorf("不应扫描忽略文件: %v", it)
		}
	}

	// 合并为 Finding：external recommendation + category runtime_security
	calc := NewScoreCalculator("")
	merged := MergeExternalFindings(items, "iast", "runtime_security", "IAST_UNKNOWN", calc)
	if len(merged) != len(items) {
		t.Fatalf("merged = %d, want %d", len(merged), len(items))
	}
	for _, m := range merged {
		if m.Category != "runtime_security" || m.ExtraData["source"] != "iast-heuristic" {
			t.Errorf("合并后字段不符: %+v", m)
		}
		if m.Recommendation != "结合运行时调用链复核风险路径，并在目标环境验证修复效果。" {
			t.Errorf("默认建议不符: %q", m.Recommendation)
		}
	}
}

func TestParseFuzzingReport(t *testing.T) {
	dictReport := `{"findings":[
		{"id":"FUZZ-1","title":"Heap overflow","description":"d","severity":"HIGH","target":"parser","crash_path":"crash/1.bin","reproducer":"poc/1"},
		{"severity":"unknown-sev"},
		"skip"
	]}`
	items := ParseFuzzingReport([]byte(dictReport))
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2", len(items))
	}
	first := items[0]
	if first["id"] != "FUZZ-1" || first["title"] != "Heap overflow" || first["severity"] != "high" ||
		first["target"] != "parser" || first["crash_path"] != "crash/1.bin" || first["reproducer"] != "poc/1" ||
		first["source"] != "fuzzing" {
		t.Errorf("第一条解析不符: %v", first)
	}
	second := items[1]
	if second["id"] != "FUZZ-UNKNOWN" || second["title"] != "Fuzzing finding" || second["severity"] != "medium" {
		t.Errorf("缺省字段回退不符: %v", second)
	}
	listItems := ParseFuzzingReport([]byte(`[{"id":"F-LIST","severity":"低"}]`))
	if len(listItems) != 1 || listItems[0]["severity"] != "medium" {
		t.Errorf("顶层数组解析不符: %v", listItems)
	}
}

func TestRunFuzzingScan_ReportAndBuiltin(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "fuzz-report.json")
	writeFile(t, reportPath, `[{"id":"FUZZ-R1","severity":"high","target":"parser"}]`)
	items, degradation := RunFuzzingScan(dir, reportPath, "")
	if degradation != "" || len(items) != 1 || items[0]["id"] != "FUZZ-R1" {
		t.Fatalf("报告接入结果不符: items=%v degradation=%q", items, degradation)
	}

	// 无报告 + 有依赖清单 + 无 fuzz 入口 → FUZZ-TARGET-MISSING
	proj := filepath.Join(dir, "proj")
	writeFile(t, filepath.Join(proj, "package.json"), `{"name":"x"}`)
	writeFile(t, filepath.Join(proj, "src", "index.js"), "console.log(1)\n")
	items, degradation = RunFuzzingScan(proj, "", "")
	if degradation == "" || !strings.Contains(degradation, "未导入 fuzzing 崩溃报告") {
		t.Errorf("缺少降级说明: %q", degradation)
	}
	if len(items) != 1 || items[0]["id"] != "FUZZ-TARGET-MISSING" || items[0]["severity"] != "low" ||
		items[0]["source"] != "fuzzing-heuristic" {
		t.Fatalf("缺入口检查结果不符: %v", items)
	}

	// 有 fuzz 入口 + 无语料 → FUZZ-CORPUS-MISSING
	writeFile(t, filepath.Join(proj, "tests", "fuzz_parser.py"), "def fuzz(): pass\n")
	items, _ = RunFuzzingScan(proj, "", "")
	if len(items) != 1 || items[0]["id"] != "FUZZ-CORPUS-MISSING" || items[0]["severity"] != "medium" {
		t.Fatalf("缺语料检查结果不符: %v", items)
	}
	// 配置语料目录后不再报缺语料
	corpus := filepath.Join(dir, "corpus")
	writeFile(t, filepath.Join(corpus, "seed1"), "a")
	writeFile(t, filepath.Join(corpus, "sub", "seed2"), "b")
	items, _ = RunFuzzingScan(proj, "", corpus)
	if len(items) != 0 {
		t.Errorf("有语料时不应报缺语料: %v", items)
	}
	// 无依赖清单、无 fuzz 入口 → 0 findings
	bare := filepath.Join(dir, "bare")
	writeFile(t, filepath.Join(bare, "notes.txt"), "hi")
	if items, _ := RunFuzzingScan(bare, "", ""); len(items) != 0 {
		t.Errorf("无清单无入口不应产出 finding: %v", items)
	}

	// 合并：target 作为 file_path 参与 component_name / 描述
	calc := NewScoreCalculator("")
	merged := MergeExternalFindings([]map[string]any{
		{"id": "FUZZ-X", "title": "t", "description": "crash", "severity": "high", "target": "src/parser.py", "source": "fuzzing"},
	}, "fuzzing", "fuzzing", "FUZZ_UNKNOWN", calc)
	if len(merged) != 1 || merged[0].Category != "fuzzing" || merged[0].ComponentName != "parser.py" ||
		!strings.Contains(merged[0].Description, "(src/parser.py)") {
		t.Errorf("fuzzing 合并字段不符: %+v", merged)
	}
	if merged[0].Recommendation != "补充 fuzz target、语料和崩溃复现用例，并纳入 CI 回归。" {
		t.Errorf("默认建议不符: %q", merged[0].Recommendation)
	}
}

func TestFuzzingCountCorpus(t *testing.T) {
	dir := t.TempDir()
	if got := fuzzingCountCorpus(""); got != 0 {
		t.Errorf("空路径 = %d", got)
	}
	if got := fuzzingCountCorpus(filepath.Join(dir, "missing")); got != 0 {
		t.Errorf("不存在目录 = %d", got)
	}
	writeFile(t, filepath.Join(dir, "single.bin"), "x")
	if got := fuzzingCountCorpus(filepath.Join(dir, "single.bin")); got != 1 {
		t.Errorf("单文件 = %d, want 1", got)
	}
	writeFile(t, filepath.Join(dir, "c", "a"), "1")
	writeFile(t, filepath.Join(dir, "c", "b"), "2")
	if got := fuzzingCountCorpus(filepath.Join(dir, "c")); got != 2 {
		t.Errorf("目录文件数 = %d, want 2", got)
	}
	_ = os.Stat
}
