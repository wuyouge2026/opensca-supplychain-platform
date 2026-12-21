package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestVersionLessThan(t *testing.T) {
	cases := []struct {
		v1, v2 string
		want   bool
	}{
		{"2.14.1", "2.17.0", true},
		{"2.17.0", "2.17.0", false},
		{"2.17.1", "2.17.0", false},
		{"1.2", "1.2.0", false},
		{"0.9", "1.0", true},
		{"1.10.0", "1.9.0", false},
		{"2.9.9", "2.10.0", true},
		{"3.2.0", "3.2.0", false},
	}
	for _, tc := range cases {
		if got := versionLessThan(tc.v1, tc.v2); got != tc.want {
			t.Errorf("versionLessThan(%q,%q) = %v, want %v", tc.v1, tc.v2, got, tc.want)
		}
	}
}

func TestLoadEOLDB(t *testing.T) {
	if got := LoadEOLDB(""); len(got) != len(builtinEOLDB) || len(got) != 22 {
		t.Errorf("空路径应回落内置表（22 条）: %d", len(got))
	}
	if got := LoadEOLDB(filepath.Join(t.TempDir(), "missing.json")); len(got) != len(builtinEOLDB) {
		t.Errorf("缺失文件应回落内置表: %d", len(got))
	}
	dir := t.TempDir()
	invalid := filepath.Join(dir, "invalid.json")
	os.WriteFile(invalid, []byte("{bad"), 0o644)
	if got := LoadEOLDB(invalid); len(got) != len(builtinEOLDB) {
		t.Errorf("非法 JSON 应回落内置表: %d", len(got))
	}
	notArray := filepath.Join(dir, "obj.json")
	os.WriteFile(notArray, []byte(`{"a":1}`), 0o644)
	if got := LoadEOLDB(notArray); len(got) != len(builtinEOLDB) {
		t.Errorf("非数组应回落内置表: %d", len(got))
	}
	// 空数组是显式声明「无已知 EOL」，不回落
	emptyArr := filepath.Join(dir, "empty.json")
	os.WriteFile(emptyArr, []byte(`[]`), 0o644)
	if got := LoadEOLDB(emptyArr); len(got) != 0 {
		t.Errorf("空数组不应回落内置表: %d", len(got))
	}
	custom := filepath.Join(dir, "custom.json")
	os.WriteFile(custom, []byte(`[{"ecosystem":"pypi","package":"django","max_safe_version":"9.0.0","eol_date":"2030-01","reason":"custom eol"}]`), 0o644)
	got := LoadEOLDB(custom)
	if len(got) != 1 || got[0].Package != "django" || got[0].MaxSafeVersion != "9.0.0" {
		t.Errorf("自定义 EOL 表解析不符: %+v", got)
	}
}

func TestDetectLifecycleEcosystem(t *testing.T) {
	cases := []struct {
		language, purl, want string
	}{
		{"java", "", "maven"},
		{"python", "", "pypi"},
		{"javascript", "", "npm"},
		{"typescript", "", "npm"},
		{"rust", "", "cargo"},
		{"golang", "", "golang"},
		{"", "pkg:pypi/requests@2.25.0", "pypi"},
		{"java", "pkg:npm/lodash@4.17.20", "npm"}, // purl 优先
		{"unknown", "", "generic"},
		{"", "", "generic"},
	}
	for _, tc := range cases {
		if got := DetectLifecycleEcosystem(tc.language, tc.purl); got != tc.want {
			t.Errorf("DetectLifecycleEcosystem(%q,%q) = %q, want %q", tc.language, tc.purl, got, tc.want)
		}
	}
}

func TestAnalyzeComponentLifecycle_ParityWithPython(t *testing.T) {
	// EOL：log4j-core 2.14.1
	got := AnalyzeComponentLifecycle(Component{Name: "log4j-core", Version: "2.14.1", Language: "java"}, builtinEOLDB)
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(got), got)
	}
	f := got[0]
	if f.RuleID != "LIFECYCLE-EOL" || f.RuleName != "组件已停服" || f.Category != "vulnerability" || f.Severity != "medium" {
		t.Errorf("EOL finding 元数据不符: %+v", f)
	}
	if f.Description != "组件 log4j-core@2.14.1 已停止安全更新 （2023-08）: Log4j 2.17.0 以下版本存在 Log4Shell 漏洞" {
		t.Errorf("EOL 描述不符: %q", f.Description)
	}
	if f.Recommendation != "升级 log4j-core 到 2.17.0 或更高版本" {
		t.Errorf("EOL 建议不符: %q", f.Recommendation)
	}
	if f.ExtraData["base_score"] != 60 || f.ExtraData["eol_date"] != "2023-08" ||
		f.ExtraData["max_safe_version"] != "2.17.0" || f.ExtraData["lifecycle_status"] != "eol" ||
		f.ExtraData["category"] != "lifecycle" {
		t.Errorf("EOL extra_data 不符: %v", f.ExtraData)
	}
	// 已到安全版本 → 无 EOL
	if got := AnalyzeComponentLifecycle(Component{Name: "log4j-core", Version: "2.17.0", Language: "java"}, builtinEOLDB); len(got) != 0 {
		t.Errorf("2.17.0 不应报 EOL: %+v", got)
	}

	// purl 优先于语言：java 语言 + pypi purl → requests EOL 命中
	req := AnalyzeComponentLifecycle(Component{Name: "requests", Version: "2.25.0", Language: "java", Purl: "pkg:pypi/requests@2.25.0"}, builtinEOLDB)
	if len(req) != 1 || req[0].RuleID != "LIFECYCLE-EOL" || req[0].Description != "组件 requests@2.25.0 已停止安全更新 （2024-06）: requests 2.31 以下需要安全更新" {
		t.Errorf("purl 生态优先不符: %+v", req)
	}
	if got := AnalyzeComponentLifecycle(Component{Name: "requests", Version: "2.31.0", Language: "python"}, builtinEOLDB); len(got) != 0 {
		t.Errorf("requests 2.31.0 不应报 EOL: %+v", got)
	}

	// 包名前缀匹配：log4j-core-extra 以 log4j-core 前缀命中
	prefixHit := AnalyzeComponentLifecycle(Component{Name: "log4j-core-extra", Version: "2.14.1", Language: "java"}, builtinEOLDB)
	if len(prefixHit) != 1 || prefixHit[0].RuleID != "LIFECYCLE-EOL" {
		t.Errorf("前缀匹配应命中 EOL: %+v", prefixHit)
	}
	// 生态不匹配不命中（lodash 是 npm，不是 pypi）
	if got := AnalyzeComponentLifecycle(Component{Name: "lodash", Version: "4.17.20", Language: "python"}, builtinEOLDB); len(got) != 0 {
		t.Errorf("生态不匹配不应命中: %+v", got)
	}
	// npm 生态命中
	if got := AnalyzeComponentLifecycle(Component{Name: "lodash", Version: "4.17.20", Language: "javascript"}, builtinEOLDB); len(got) != 1 || got[0].RuleID != "LIFECYCLE-EOL" {
		t.Errorf("npm lodash 4.17.20 应命中 EOL: %+v", got)
	}

	// 0.x 早期版本（len > 3）
	alpha := AnalyzeComponentLifecycle(Component{Name: "early-pkg", Version: "0.5.0", Language: "python"}, builtinEOLDB)
	if len(alpha) != 1 || alpha[0].RuleID != "LIFECYCLE-ALPHA" || alpha[0].Severity != "low" ||
		alpha[0].Category != "code_quality" || alpha[0].ExtraData["base_score"] != 20 ||
		alpha[0].Description != "组件 early-pkg@0.5.0 处于 0.x 早期开发阶段，API 可能不稳定" {
		t.Errorf("ALPHA finding 不符: %+v", alpha)
	}
	if got := AnalyzeComponentLifecycle(Component{Name: "early-pkg", Version: "0.5", Language: "python"}, builtinEOLDB); len(got) != 0 {
		t.Errorf("0.5 长度不足 4 不应报 ALPHA: %+v", got)
	}
	// 空名/空版本不产出
	if got := AnalyzeComponentLifecycle(Component{Name: "", Version: "1.0"}, builtinEOLDB); len(got) != 0 {
		t.Errorf("空名不应产出: %+v", got)
	}
	if got := AnalyzeComponentLifecycle(Component{Name: "x", Version: ""}, builtinEOLDB); len(got) != 0 {
		t.Errorf("空版本不应产出: %+v", got)
	}
}

func TestRules_LifecycleFlagAndCustomDB(t *testing.T) {
	// 规则目录内的 eol-db.json 覆盖内置表
	rulesDir := t.TempDir()
	os.WriteFile(filepath.Join(rulesDir, "eol-db.json"), []byte(`[{"ecosystem":"pypi","package":"django","max_safe_version":"9.0.0","eol_date":"2030-01","reason":"custom eol"}]`), 0o644)
	data := LoadRuleData(rulesDir)
	if len(data.EOLDB) != 1 {
		t.Fatalf("LoadRuleData 应加载自定义 EOL 表: %d", len(data.EOLDB))
	}
	withFlag := data.AnalyzeComponent(Component{Name: "django", Version: "3.0.0", Language: "python"}, nil, RuleFlags{Lifecycle: true})
	if len(withFlag) != 1 || withFlag[0].RuleID != "LIFECYCLE-EOL" || withFlag[0].Description != "组件 django@3.0.0 已停止安全更新 （2030-01）: custom eol" {
		t.Errorf("自定义 EOL 表 / Lifecycle 开关不生效: %+v", withFlag)
	}
	withoutFlag := data.AnalyzeComponent(Component{Name: "django", Version: "3.0.0", Language: "python"}, nil, RuleFlags{})
	for _, f := range withoutFlag {
		if f.RuleID == "LIFECYCLE-EOL" || f.RuleID == "LIFECYCLE-ALPHA" {
			t.Errorf("Lifecycle 关闭时不应产出生命周期 finding: %+v", f)
		}
	}
}

func TestScanner_LifecycleEnabled(t *testing.T) {
	t.Setenv("OPENSCA_LIBPACK_ROOT", "")
	cfg := fixtureScanConfig(t, t.TempDir(), "standard")
	cfg.EnableLifecycleCheck = true
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	// 夹具中 log4j-core@2.14.1 < 2.17.0（maven）与 requests@2.25.0 < 2.31.0（pypi）应触发 LIFECYCLE-EOL
	// （lodash@4.17.21-beta.1 数字段 [4,17,21,1] 不小于 [4,17,21,0]，与 Python 一致不命中）
	eol := map[string]bool{}
	alphaCount := 0
	for _, f := range report.AllFindings {
		if f.RuleID == "LIFECYCLE-EOL" {
			eol[f.ComponentName] = true
		}
		if f.RuleID == "LIFECYCLE-ALPHA" {
			alphaCount++
		}
	}
	if !eol["log4j-core"] || !eol["requests"] {
		t.Errorf("LIFECYCLE-EOL 应命中 log4j-core 与 requests: %v", eol)
	}
	if eol["lodash"] {
		t.Errorf("lodash@4.17.21-beta.1 不应报 EOL（与 Python 版本比较一致）: %v", eol)
	}
	if alphaCount == 0 {
		t.Errorf("夹具存在 0.x 版本组件（@napi-rs/canvas@0.1.0），应触发 LIFECYCLE-ALPHA")
	}
	// 引擎覆盖阶段列表不因生命周期规则变化（与 Python build_default_stages 一致仍为 18 个）
	if len(report.EngineCoverage) != 18 {
		t.Errorf("engine_coverage 阶段数 = %d, want 18", len(report.EngineCoverage))
	}
}
