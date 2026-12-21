package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDeduplicateFindings_Strategies(t *testing.T) {
	mk := func(desc, rec, sev, source string, cvss float64) Finding {
		f := NewFinding()
		f.RuleID = "R"
		f.ComponentName = "pkg"
		f.ComponentVersion = "1.0"
		f.Description = desc
		f.Recommendation = rec
		f.Severity = sev
		f.ExtraData = map[string]any{"source": source, "file_path": "x.py", "cvss_score": cvss}
		return f
	}
	first := mk("descA", "recA", "low", "osv-scanner", 9.0)
	second := mk("", "", "", "trivy", 7.5)
	second.RuleName = ""

	t.Run("standard keeps old non-empty fields and merges sources", func(t *testing.T) {
		got := DeduplicateFindings([]Finding{first, second}, "standard")
		if len(got) != 1 {
			t.Fatalf("len = %d, want 1", len(got))
		}
		f := got[0]
		if f.Description != "descA" || f.Recommendation != "recA" || f.Severity != "low" {
			t.Errorf("旧的非空字段未保留: %+v", f)
		}
		if f.ExtraData["source"] != "osv-scanner+trivy" {
			t.Errorf("source = %v, want osv-scanner+trivy", f.ExtraData["source"])
		}
		if f.ExtraData["cvss_score"] != 7.5 {
			t.Errorf("standard 应保留新 finding 的 cvss: %v", f.ExtraData["cvss_score"])
		}
	})

	t.Run("aggressive keeps higher cvss", func(t *testing.T) {
		got := DeduplicateFindings([]Finding{first, second}, "aggressive")
		if got[0].ExtraData["cvss_score"] != 9.0 {
			t.Errorf("aggressive cvss = %v, want 9.0", got[0].ExtraData["cvss_score"])
		}
	})

	t.Run("minimal keeps first", func(t *testing.T) {
		got := DeduplicateFindings([]Finding{first, second}, "minimal")
		if len(got) != 1 || got[0].Description != "descA" || got[0].ExtraData["source"] != "osv-scanner" {
			t.Errorf("minimal 结果不符: %+v", got)
		}
	})

	t.Run("different location keeps separate entries", func(t *testing.T) {
		other := mk("descB", "recB", "high", "semgrep", 5.0)
		other.ExtraData["file_path"] = "y.py"
		got := DeduplicateFindings([]Finding{first, other}, "standard")
		if len(got) != 2 {
			t.Fatalf("len = %d, want 2", len(got))
		}
		if got[0].Description != "descA" || got[1].Description != "descB" {
			t.Errorf("顺序/内容不符: %+v", got)
		}
	})

	t.Run("empty strategy defaults to standard", func(t *testing.T) {
		got := DeduplicateFindings([]Finding{first, second}, "")
		if len(got) != 1 || got[0].ExtraData["source"] != "osv-scanner+trivy" {
			t.Errorf("默认策略应为 standard: %+v", got)
		}
	})
}

func TestUpgradeRecommendation(t *testing.T) {
	cases := []struct {
		pkg, fixed, ver string
		want            string
	}{
		{"requests", "2.32.0", "2.25.0", "升级 requests 2.25.0 至 2.32.0"},
		{"requests", "", "2.25.0", "升级 requests 2.25.0 至上游修复版本（上游未提供版本号，请查该组件对应 advisory / CHANGELOG 确认）"},
		{"requests", "", "", "升级 requests 至上游修复版本（上游未提供版本号，请查该组件对应 advisory / CHANGELOG 确认）"},
	}
	for _, tc := range cases {
		var fixed any = tc.fixed
		if got := UpgradeRecommendation(tc.pkg, fixed, tc.ver); got != tc.want {
			t.Errorf("UpgradeRecommendation(%q,%q,%q) = %q, want %q", tc.pkg, tc.fixed, tc.ver, got, tc.want)
		}
	}
}

func TestPublicPath(t *testing.T) {
	cases := map[string]string{
		"/tmp/opensca-scan-abc123/project/src/app.py": "src/app.py",
		"/tmp/opensca-scan-abc123/src/util.py":        "util.py",
		"src/index.js":                                "src/index.js",
		"":                                            "",
		"/tmp/xyz/file.py":                            "file.py",
	}
	for in, want := range cases {
		if got := PublicPath(in); got != want {
			t.Errorf("PublicPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveZizmorReportPath(t *testing.T) {
	projectRoot := filepath.Join("testdata", "project")
	target := filepath.Join(projectRoot, ".github", "workflows")
	if got := ResolveZizmorReportPath("", projectRoot, target); got != "" {
		t.Errorf("空 uri 应返回空串，得到 %q", got)
	}
	if got, want := ResolveZizmorReportPath("ci.yml", projectRoot, target), filepath.Join(target, "ci.yml"); got != want {
		t.Errorf("相对 target = %q, want %q", got, want)
	}
	if got, want := ResolveZizmorReportPath(".github/workflows/ci.yml", projectRoot, target), filepath.Join(projectRoot, ".github", "workflows", "ci.yml"); got != want {
		t.Errorf("仓库根相对 = %q, want %q", got, want)
	}
	abs, err := filepath.Abs(filepath.Join(projectRoot, "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := ResolveZizmorReportPath(abs, projectRoot, target); got != abs {
		t.Errorf("绝对路径应原样返回: %q (abs=%q)", got, abs)
	}
}

func TestParseSARIF_FromFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "inputs", "zizmor.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(raw, &sarif); err != nil {
		t.Fatal(err)
	}
	items := ParseSARIF(sarif, "zizmor", "cicd")
	if len(items) != 3 {
		t.Fatalf("len = %d, want 3", len(items))
	}
	if items[0]["id"] != "github-actions/unpinned-action" || items[0]["severity"] != "high" ||
		items[0]["file_path"] != "ci.yml" || items[0]["line"] != 14 || items[0]["reference"] != "https://docs.zizmor.sh/audits/#unpinned-action" {
		t.Errorf("第一条 SARIF 解析不符: %#v", items[0])
	}
	if items[1]["severity"] != "medium" || items[1]["title"] != "Dangerous triggers" {
		t.Errorf("第二条 SARIF 解析不符: %#v", items[1])
	}
	if items[2]["severity"] != "low" || items[2]["file_path"] != "" || items[2]["line"] != nil {
		t.Errorf("第三条 SARIF 解析不符: %#v", items[2])
	}
	if items[0]["category"] != "cicd" || items[0]["source"] != "zizmor" {
		t.Errorf("category/source 缺失: %#v", items[0])
	}
}

func TestExtractCVEFromDescription(t *testing.T) {
	if got := ExtractCVEFromDescription("fixed cve-2021-44228 in 2.15.0"); got != "CVE-2021-44228" {
		t.Errorf("got %q", got)
	}
	if got := ExtractCVEFromDescription("no id here"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestFnMatchPython(t *testing.T) {
	cases := []struct {
		name, pattern string
		want          bool
	}{
		{"evil.untrusted-source.com", "*.untrusted-source.com", true},
		{"github.com", "*.untrusted-source.com", false},
		{"github.com/unknown-org/repo", "github.com/unknown-org/*", true},
		{"github.com/known-org/repo", "github.com/unknown-org/*", false},
	}
	for _, tc := range cases {
		if got := fnmatchPython(tc.name, tc.pattern); got != tc.want {
			t.Errorf("fnmatchPython(%q, %q) = %v, want %v", tc.name, tc.pattern, got, tc.want)
		}
	}
}

func TestFullNameFromPURL(t *testing.T) {
	cases := map[string]string{
		"pkg:npm/%40napi-rs/canvas@0.1.0": "@napi-rs/canvas",
		"pkg:npm/@scope/name@1.0.0":       "@scope/name",
		"pkg:npm/lodash@4.17.21":          "",
		"pkg:pypi/requests@2.25.0":        "",
		"pkg:npm/%40scope/name":           "@scope/name",
	}
	for in, want := range cases {
		if got := FullNameFromPURL(in); got != want {
			t.Errorf("FullNameFromPURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizePURL(t *testing.T) {
	if got := NormalizePURL("npm/@scope/name@1.0.0"); got != "pkg:npm/%40scope/name@1.0.0" {
		t.Errorf("got %q", got)
	}
	if got := NormalizePURL("pkg:npm/@scope/name"); got != "pkg:npm/%40scope/name" {
		t.Errorf("got %q", got)
	}
	if got := NormalizePURL(""); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestParseSARIF_Empty(t *testing.T) {
	if got := ParseSARIF(map[string]any{}, "x", ""); !reflect.DeepEqual(got, []map[string]any{}) {
		t.Errorf("空 SARIF 应返回空列表: %#v", got)
	}
}
