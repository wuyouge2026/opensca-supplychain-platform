package scan

import (
	"reflect"
	"testing"
)

func TestBackfillComponentsFromFindings(t *testing.T) {
	mkFinding := func(ruleID, comp, ver, source string, extra map[string]any) Finding {
		f := NewFinding()
		f.RuleID = ruleID
		f.ComponentName = comp
		f.ComponentVersion = ver
		f.Category = "vulnerability"
		f.ExtraData = map[string]any{"source": source}
		for k, v := range extra {
			f.ExtraData[k] = v
		}
		return f
	}
	known := []EnhancedComponent{{Component: Component{Name: "requests", Version: "2.25.0"}}}
	findings := []Finding{
		mkFinding("CVE-1", "left-pad", "1.3.0", "trivy", map[string]any{
			"pkg_path": "node_modules/left-pad", "pkg_type": "npm", "purl": "pkg:npm/left-pad@1.3.0",
		}),
		mkFinding("CVE-2", "left-pad", "1.3.0", "trivy", map[string]any{"pkg_path": "node_modules/left-pad", "pkg_type": "npm"}),
		mkFinding("CVE-3", "requests", "2.25.0", "osv-scanner+trivy", nil),                           // 已在 known 中
		mkFinding("python.rule", "app.py", "", "semgrep", map[string]any{"file_path": "src/app.py"}), // 代码级发现不造组件
		mkFinding("CVE-4", "requests", "2.25.0", "osv-scanner", nil),                                 // 同一组件另一版本/来源
		mkFinding("OSV-1", "requests", "2.31.0", "osv-scanner", map[string]any{"ecosystem": "PyPI"}),
		mkFinding("DEPENDENCY_COMPONENT", "lodash", "", "dependency-document", map[string]any{"purl": "pkg:npm/lodash@4.17.21"}),
	}
	got := BackfillComponentsFromFindings(known, findings)
	if len(got) != 4 {
		t.Fatalf("components = %d, want 4（known requests + left-pad + requests@2.31.0 + lodash@unknown）: %+v", len(got), got)
	}
	lp := got[1]
	if lp.Component.Name != "left-pad" || lp.Component.Version != "1.3.0" || lp.Component.Language != "npm" ||
		lp.Component.Purl != "pkg:npm/left-pad@1.3.0" || len(lp.Component.Paths) != 1 ||
		lp.Component.Paths[0] != "node_modules/left-pad" {
		t.Errorf("left-pad 组件字段不符: %+v", lp.Component)
	}
	if len(lp.Findings) != 2 {
		t.Errorf("left-pad findings = %d, want 2", len(lp.Findings))
	}
	if v, _ := lp.Component.RawMetadata["backfilled_from_findings"].(bool); !v {
		t.Errorf("raw_metadata 缺少 backfilled_from_findings: %+v", lp.Component.RawMetadata)
	}
	if got[2].Component.Name != "requests" || got[2].Component.Version != "2.31.0" || got[2].Component.Language != "PyPI" {
		t.Errorf("requests@2.31.0 反推不符: %+v", got[2].Component)
	}
	if got[3].Component.Name != "lodash" || got[3].Component.Version != "unknown" || got[3].Component.Purl != "pkg:npm/lodash@4.17.21" {
		t.Errorf("lodash 占位组件反推不符: %+v", got[3].Component)
	}
	// 幂等：对 version 非空的普通发现，同一发现流再反推不新增
	// （注意：空 version 的 dependency-document 占位发现反推后组件版本为 unknown，
	//  再次反推时 (name, "") 不在 known 中会重复——Python 版同此行为，见 parity 记录。）
	nonEmpty := findings[:len(findings)-1]
	again := BackfillComponentsFromFindings(got, nonEmpty)
	if len(again) != len(got) {
		t.Errorf("反推不幂等: %d -> %d", len(got), len(again))
	}
}

func TestSuggestUpgrade_ParityWithPython(t *testing.T) {
	cases := []struct {
		rng, current string
		want         map[string]any
	}{
		{"[2.0.0,2.15.0)", "2.14.1", map[string]any{
			"strategy": "minimal-bump", "current_version": "2.14.1", "suggested_version": "2.15.0",
			"same_major": true, "reason": "受影响区间 [2.0.0,2.15.0)；2.15.0 为首个不受影响的版本（最小升级，同主版本）",
		}},
		{"[2.0.0,2.15.0]", "2.14.1", map[string]any{
			"strategy": "minimal-bump", "current_version": "2.14.1", "suggested_version": "2.15.1",
			"same_major": true, "reason": "受影响区间 [2.0.0,2.15.0]；2.15.1 为首个不受影响的版本（最小升级，同主版本）",
		}},
		{"(1.0,*)", "2.0.0", map[string]any{
			"strategy": "manual", "current_version": "2.0.0", "suggested_version": "",
			"same_major": false, "reason": "受影响区间上界无界，无法从区间推断安全版本；建议升级到官方最新稳定版",
		}},
		{"[1.0,2.0)", "1.5.0", map[string]any{
			"strategy": "minimal-bump", "current_version": "1.5.0", "suggested_version": "2.0",
			"same_major": false, "reason": "受影响区间 [1.0,2.0)；2.0 为首个不受影响的版本（最小升级，跨主版本）",
		}},
		{"(<2.0)", "1.5.0", map[string]any{
			"strategy": "none", "current_version": "1.5.0", "suggested_version": "",
			"same_major": false, "reason": "当前版本 1.5.0 不在受影响区间 (<2.0) 内，无需升级",
		}},
	}
	for _, tc := range cases {
		got := SuggestUpgrade(tc.rng, tc.current)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("SuggestUpgrade(%q,%q) =\n %#v\nwant\n %#v", tc.rng, tc.current, got, tc.want)
		}
	}
}

func TestSuggestForComponent_ParityWithPython(t *testing.T) {
	got := SuggestForComponent("log4j-core", "2.14.1", []FixVulnRef{
		{AffectedVersion: "[2.0.0,2.15.0)", CveID: "CVE-2021-44228"},
	})
	want := map[string]any{
		"strategy": "minimal-bump", "current_version": "2.14.1", "suggested_version": "2.15.0", "same_major": true,
		"reason": "组件 log4j-core 2.14.1：受影响区间 [2.0.0,2.15.0)；2.15.0 为首个不受影响的版本（最小升级，同主版本）（涉及 CVE-2021-44228）",
		"cves":   []string{"CVE-2021-44228"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SuggestForComponent =\n %#v\nwant\n %#v", got, want)
	}
	manual := SuggestForComponent("log4j-core", "2.14.1", []FixVulnRef{
		{AffectedVersion: "", CveID: "CVE-2021-44228"}, {CveID: ""},
	})
	wantManual := map[string]any{
		"strategy": "manual", "current_version": "2.14.1", "suggested_version": "", "same_major": false,
		"reason": "漏洞缺少受影响版本区间，请参考漏洞通告人工确认",
	}
	if !reflect.DeepEqual(manual, wantManual) {
		t.Errorf("无区间时应返回 manual: %#v", manual)
	}
}
