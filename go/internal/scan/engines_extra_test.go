package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunSecretScan(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "src", "app.py"), "print('hi')\naws = 'AKIAABCDEFGHIJKLMNOP'\n")
	writeFile(t, filepath.Join(root, ".env"), "DEBUG=1\nAPI_KEY=\"abcdefghijklmnop1234\"\n")
	writeFile(t, filepath.Join(root, "cert.txt"), "head\n-----BEGIN RSA PRIVATE KEY-----\nbody\n")
	writeFile(t, filepath.Join(root, "token.js"), "const t = 'ghp_1234567890abcdefghijklmnop';\n")
	// 被忽略目录与不支持后缀不扫描
	writeFile(t, filepath.Join(root, "node_modules", "lib.js"), "AKIAABCDEFGHIJKLMNOP\n")
	writeFile(t, filepath.Join(root, "image.bin"), "AKIAABCDEFGHIJKLMNOP\n")
	// 同一行命中多条规则只取第一条（AWS 优先）
	writeFile(t, filepath.Join(root, "multi.txt"), "AKIAABCDEFGHIJKLMNOP api_key=\"abcdefghijklmnop1234\"\n")

	findings := RunSecretScan(root)
	byRule := map[string][]map[string]any{}
	for _, f := range findings {
		byRule[getStr(f, "id", "")] = append(byRule[getStr(f, "id", "")], f)
	}
	if len(byRule["SECRET-AWS-ACCESS-KEY"]) != 2 {
		t.Errorf("AWS key findings = %d, want 2 (app.py + multi.txt): %v", len(byRule["SECRET-AWS-ACCESS-KEY"]), byRule)
	}
	if len(byRule["SECRET-GENERIC-API-KEY"]) != 1 {
		t.Errorf("generic API key findings = %d, want 1 (.env; multi.txt 仅首条规则): %v", len(byRule["SECRET-GENERIC-API-KEY"]), byRule)
	}
	pk := byRule["SECRET-PRIVATE-KEY"]
	if len(pk) != 1 || pk[0]["severity"] != "critical" || pk[0]["line"] != 2 || pk[0]["source"] != "secret-builtin" {
		t.Errorf("私钥 finding 不符: %v", pk)
	}
	gh := byRule["SECRET-GITHUB-TOKEN"]
	if len(gh) != 1 || gh[0]["severity"] != "high" {
		t.Errorf("GitHub token finding 不符: %v", gh)
	}
	var aws map[string]any
	for _, f := range byRule["SECRET-AWS-ACCESS-KEY"] {
		if strings.HasSuffix(getStr(f, "file_path", ""), "app.py") {
			aws = f
		}
	}
	if aws == nil {
		t.Fatalf("缺少 app.py 的 AWS finding: %v", byRule["SECRET-AWS-ACCESS-KEY"])
	}
	if aws["severity"] != "high" || aws["line"] != 2 || !strings.Contains(getStr(aws, "description", ""), ":2 发现疑似敏感信息。") {
		t.Errorf("AWS finding 字段不符: %v", aws)
	}
	for _, f := range findings {
		fp := getStr(f, "file_path", "")
		if strings.Contains(fp, "node_modules") || strings.HasSuffix(fp, "image.bin") {
			t.Errorf("不应扫描被忽略文件: %s", fp)
		}
	}
	// 合并为 Finding：source 取 item.source（secret-builtin）
	calc := NewScoreCalculator("")
	merged := MergeExternalFindings(findings, "secret", "secret", "SECRET_UNKNOWN", calc)
	if len(merged) != len(findings) {
		t.Errorf("merged = %d, want %d", len(merged), len(findings))
	}
	sawApp := false
	for _, m := range merged {
		if m.Category != "secret" || m.ExtraData["source"] != "secret-builtin" {
			t.Errorf("合并后字段不符: %+v", m)
		}
		if m.Recommendation != "立即移除仓库中的敏感信息，轮换相关密钥，并补充提交前密钥扫描。" {
			t.Errorf("默认建议不符: %q", m.Recommendation)
		}
		if m.ComponentName == "app.py" {
			sawApp = true
		}
	}
	if !sawApp {
		t.Errorf("合并结果缺少 app.py 对应 finding: %+v", merged)
	}
}

func TestRunProvenanceScan(t *testing.T) {
	// 空目录 → MISSING
	empty := t.TempDir()
	got := RunProvenanceScan(empty)
	if len(got) != 1 || got[0]["id"] != "PROVENANCE-MISSING" || got[0]["severity"] != "medium" {
		t.Errorf("空目录应报 PROVENANCE-MISSING: %v", got)
	}

	// 合法 SLSA（subject）→ 无 finding
	okDir := t.TempDir()
	writeFile(t, filepath.Join(okDir, "slsa-provenance.json"), `{"subject":[{"name":"pkg"}]}`)
	if got := RunProvenanceScan(okDir); len(got) != 0 {
		t.Errorf("合法 subject 不应报 finding: %v", got)
	}

	// predicate.materials → 视为有 subject
	predDir := t.TempDir()
	writeFile(t, filepath.Join(predDir, "provenance.json"), `{"predicate":{"materials":[{"uri":"x"}]}}`)
	if got := RunProvenanceScan(predDir); len(got) != 0 {
		t.Errorf("predicate.materials 不应报 finding: %v", got)
	}

	// 合法 JSON 但缺 subject
	noSubjectDir := t.TempDir()
	writeFile(t, filepath.Join(noSubjectDir, "attestation.json"), `{"foo":"bar"}`)
	got = RunProvenanceScan(noSubjectDir)
	if len(got) != 1 || got[0]["id"] != "PROVENANCE-SUBJECT-MISSING" || got[0]["severity"] != "low" {
		t.Errorf("缺 subject 应报 PROVENANCE-SUBJECT-MISSING: %v", got)
	}

	// 非法 JSON
	badDir := t.TempDir()
	writeFile(t, filepath.Join(badDir, "attestation.json"), `{not json`)
	got = RunProvenanceScan(badDir)
	if len(got) != 1 || got[0]["id"] != "PROVENANCE-INVALID" || got[0]["severity"] != "low" {
		t.Errorf("非法 JSON 应报 PROVENANCE-INVALID: %v", got)
	}

	// 非 .json 的来源证明文件（cosign.bundle）存在即视为有证明，不解析
	bundleDir := t.TempDir()
	writeFile(t, filepath.Join(bundleDir, "cosign.bundle"), "opaque-bundle")
	if got := RunProvenanceScan(bundleDir); len(got) != 0 {
		t.Errorf("cosign.bundle 存在不应报 finding: %v", got)
	}

	// 合并：item.source=provenance → extra_data.source=provenance
	calc := NewScoreCalculator("")
	merged := MergeExternalFindings(RunProvenanceScan(empty), "provenance", "provenance", "PROVENANCE_UNKNOWN", calc)
	if len(merged) != 1 || merged[0].Category != "provenance" || merged[0].ComponentName != "provenance" {
		t.Errorf("合并结果不符: %+v", merged)
	}
	if merged[0].Recommendation != "补充构建来源证明、签名和制品摘要绑定，纳入交付证据包。" {
		t.Errorf("默认建议不符: %q", merged[0].Recommendation)
	}
}

func TestHasIACFiles(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"plain project", map[string]string{"README.md": "hi", "main.go": "package main"}, false},
		{"Dockerfile", map[string]string{"Dockerfile": "FROM alpine"}, true},
		{"Containerfile", map[string]string{"deploy/Containerfile": "FROM alpine"}, true},
		{"*.dockerfile", map[string]string{"app.dockerfile": "FROM alpine"}, true},
		{"terraform", map[string]string{"infra/main.tf": "resource \"x\" \"y\" {}"}, true},
		{"tfvars", map[string]string{"infra/prod.tfvars": "a=1"}, true},
		{"docker-compose", map[string]string{"docker-compose.dev.yml": "services: {}"}, true},
		{"k8s yaml", map[string]string{"k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\n"}, true},
		{"plain yaml", map[string]string{"config.yaml": "name: demo\n"}, false},
		{"ignored dir", map[string]string{"node_modules/pkg/Dockerfile": "FROM alpine"}, false},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		for rel, content := range tc.files {
			writeFile(t, filepath.Join(dir, filepath.FromSlash(rel)), content)
		}
		if got := HasIACFiles(dir, 2000); got != tc.want {
			t.Errorf("%s: HasIACFiles = %v, want %v", tc.name, got, tc.want)
		}
	}
	if HasIACFiles(filepath.Join(t.TempDir(), "missing"), 2000) {
		t.Error("不存在的目录应为 false")
	}
}

func TestParseTrivyConfigOutput(t *testing.T) {
	raw := `{"Results":[
		{"Target":"Dockerfile","Misconfigurations":[
			{"ID":"DS002","Title":"Image user should not be root","Severity":"HIGH","Description":"Running as root",
			 "Resolution":"Add USER","References":[{"URL":"https://a.example/1"},{"URL":"https://a.example/2"},{"URL":"https://a.example/3"},{"URL":"https://a.example/4"}]}
		]},
		{"Target":"k8s/deploy.yaml","Misconfigurations":[
			{"ID":"KSV001","Title":"","Severity":"MEDIUM","Description":"","Resolution":""},
			{"ID":"","Title":"skip me","Severity":"HIGH"}
		]}
	]}`
	items, err := ParseTrivyConfigOutput([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2（空 ID 跳过）", len(items))
	}
	first := items[0]
	if first["rule_id"] != "misconfig.DS002" || first["title"] != "Image user should not be root" ||
		first["severity"] != "high" || first["component_name"] != "Dockerfile" ||
		first["source"] != "trivy-config" || len(first["references"].([]string)) != 3 {
		t.Errorf("第一条解析不符: %v", first)
	}
	second := items[1]
	if second["rule_id"] != "misconfig.KSV001" || second["title"] != "KSV001" || second["severity"] != "medium" ||
		second["description"] != "" || second["recommendation"] != "" {
		t.Errorf("第二条解析不符: %v", second)
	}
	if _, err := ParseTrivyConfigOutput([]byte("not-json")); err == nil {
		t.Error("非法 JSON 应报错")
	}
	findings := ConvertMisconfigFindings(items)
	if len(findings) != 2 || findings[0].Category != "misconfig" || findings[0].RuleName != "Image user should not be root" ||
		findings[0].ComponentVersion != "" {
		t.Errorf("ConvertMisconfigFindings 不符: %+v", findings)
	}
	if findings[0].ExtraData["source"] != "trivy-config" || len(getStrSlice(findings[0].ExtraData, "references")) != 3 {
		t.Errorf("misconfig extra_data 不符: %+v", findings[0].ExtraData)
	}
}

func TestParseJellyMatches(t *testing.T) {
	empty := ParseJellyMatches("   ")
	if len(empty.Items) != 0 || !strings.Contains(empty.Degradation, "无输出") {
		t.Errorf("空输出应记降级: %+v", empty)
	}
	bad := ParseJellyMatches("{not json")
	if len(bad.Items) != 0 || !strings.Contains(bad.Degradation, "无法解析") {
		t.Errorf("坏 JSON 应记降级: %+v", bad)
	}
	notDict := ParseJellyMatches(`["a"]`)
	if len(notDict.Items) != 0 || notDict.Degradation != "" {
		t.Errorf("非 dict 应返回空且不记降级: %+v", notDict)
	}
	good := ParseJellyMatches(`{
		"CVE-2024-0001": ["src/app.js:15:5:15:40", "src/utils.js:42:10:42:25"],
		"GHSA-xxxx-xxxx-xxxx": ["src/router.js:100:1:100:50"],
		"CVE-EMPTY": []
	}`)
	if good.Degradation != "" || len(good.Items) != 2 {
		t.Fatalf("正常解析不符: %+v", good)
	}
	// 按 key 排序：CVE-2024-0001 在 GHSA-xxxx 之前
	cve := good.Items[0]
	if cve["id"] != "CVE-2024-0001" || cve["severity"] != "high" || cve["cvss_score"] != 7.0 ||
		cve["match_count"] != 2 || cve["file_name"] != "src/app.js" ||
		cve["description"] != "Jelly 在 2 个位置检测到 CVE-2024-0001 匹配" {
		t.Errorf("CVE 条目不符: %v", cve)
	}
	ghsa := good.Items[1]
	if ghsa["severity"] != "medium" || ghsa["cvss_score"] != 5.0 || ghsa["file_name"] != "src/router.js" ||
		ghsa["description"] != "Jelly 检测到 GHSA-xxxx-xxxx-xxxx 模式匹配，共 1 处" {
		t.Errorf("GHSA 条目不符: %v", ghsa)
	}
	calc := NewScoreCalculator("")
	merged := MergeToFindingsJelly(good.Items, calc)
	if len(merged) != 2 || merged[0].RuleID != "CVE-2024-0001" || merged[0].ComponentName != "app.js" ||
		merged[0].ExtraData["source"] != "jelly" || merged[0].RuleName != "Jelly: CVE-2024-0001" {
		t.Errorf("Jelly 合并结果不符: %+v", merged)
	}
	// 规则 ID 留空回退 JELLY_UNKNOWN
	unknown := MergeToFindingsJelly([]map[string]any{{"description": "d"}}, calc)
	if unknown[0].RuleID != "JELLY_UNKNOWN" {
		t.Errorf("空 id 应回退 JELLY_UNKNOWN: %q", unknown[0].RuleID)
	}
}

func TestRunJelly_Errors(t *testing.T) {
	if _, err := RunJelly(context.Background(), "jelly", "", ".", time.Second); err == nil {
		t.Error("未配置漏洞模式文件应报错")
	}
	if _, err := RunJelly(context.Background(), "jelly", filepath.Join(t.TempDir(), "missing.json"), ".", time.Second); err == nil {
		t.Error("漏洞模式文件不存在应报错")
	}
}
