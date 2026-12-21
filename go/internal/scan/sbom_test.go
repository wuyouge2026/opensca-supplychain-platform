package scan

import (
	"context"
	"encoding/json"

	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseOpenSCARaw_ComponentsAndVulnerabilities(t *testing.T) {
	raw := map[string]any{
		"info": map[string]any{"tool": "opensca-cli", "version": "3.0.11"},
		"depends": []any{
			map[string]any{
				"name": "canvas", "version": "0.1.0", "language": "javascript",
				"purl":     "pkg:npm/@napi-rs/canvas@0.1.0",
				"licenses": []any{map[string]any{"name": "MIT", "spdx_id": "MIT"}},
				"path":     "package.json",
			},
			map[string]any{
				"name": "log4j-core", "version": "2.14.1", "language": "java",
				"vendor": "org.apache.logging.log4j",
				"vulnerabilities": []any{
					map[string]any{"id": "V1", "cve_id": "CVE-2021-44228", "name": "Log4Shell", "description": "d", "suggestion": "upgrade", "security_level_id": 1, "exploit_level_id": 1},
				},
			},
			// 重复组件 + 重复漏洞（应按 name/version/vendor 与 vuln id 去重）
			map[string]any{
				"name": "canvas", "version": "0.1.0", "language": "javascript",
				"purl": "pkg:npm/@napi-rs/canvas@0.1.0",
			},
			map[string]any{
				"name": "log4j-core", "version": "2.14.1", "language": "java",
				"vendor": "org.apache.logging.log4j",
				"vulnerabilities": []any{
					map[string]any{"id": "V1", "cve_id": "CVE-2021-44228"},
					map[string]any{"id": "V2", "cve_id": "CVE-2021-45046"},
				},
			},
		},
	}
	res := ParseOpenSCARaw(raw)
	if res.ToolName != "opensca-cli" || res.ToolVersion != "3.0.11" {
		t.Errorf("tool 信息不符: %q %q", res.ToolName, res.ToolVersion)
	}
	if len(res.Components) != 2 {
		t.Fatalf("components = %d, want 2: %+v", len(res.Components), res.Components)
	}
	first := res.Components[0]
	if first.Name != "@napi-rs/canvas" || first.Purl != "pkg:npm/%40napi-rs/canvas@0.1.0" {
		t.Errorf("npm 作用域还原/规范化不符: %+v", first)
	}
	if first.LicenseSpdxID != "MIT" || len(first.Paths) != 1 || first.Paths[0] != "package.json" {
		t.Errorf("license/path 解析不符: %+v", first)
	}
	second := res.Components[1]
	if second.Purl != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
		t.Errorf("生成 purl 不符: %q", second.Purl)
	}
	if len(res.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilities = %d, want 2", len(res.Vulnerabilities))
	}
	v := res.Vulnerabilities[0]
	if v.ID != "V1" || v.CveID != "CVE-2021-44228" || v.SecurityLevelID != 1 || v.ExploitLevelID != 1 || v.Source != "opensca" {
		t.Errorf("漏洞字段不符: %+v", v)
	}
	if v.ComponentName != "log4j-core" {
		t.Errorf("ComponentName = %q, want log4j-core", v.ComponentName)
	}
}

func TestParseOpenSCARaw_Empty(t *testing.T) {
	res := ParseOpenSCARaw(nil)
	if len(res.Components) != 0 || len(res.Vulnerabilities) != 0 {
		t.Errorf("nil 输入应返回空结果: %+v", res)
	}
	if _, err := RunOpenSCACLI(context.Background(), "x", OpenSCACLIOptions{}); err == nil {
		t.Error("未配置 opensca-cli 路径应报错")
	}
	if _, err := RunOpenSCACLI(context.Background(), "x", OpenSCACLIOptions{Bin: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Error("不存在的 opensca-cli 应报错")
	}
}

func TestGenerateCycloneDXSBOM_ArtifactAndIdentityHashes(t *testing.T) {
	trivyDoc := map[string]any{
		"components": []any{
			map[string]any{"bom-ref": "root-uuid", "type": "application", "name": "demo"},
			map[string]any{
				"bom-ref": "pkg:maven/g/a@1.0", "type": "library", "name": "a", "version": "1.0",
				"purl":   "pkg:maven/g/a@1.0",
				"hashes": []any{map[string]any{"alg": "sha-256", "content": "deadbeef"}},
			},
		},
		"dependencies": []any{
			map[string]any{"ref": "root-uuid", "dependsOn": []any{"pkg:maven/g/a@1.0"}},
		},
	}
	components := []EnhancedComponent{
		{Component: Component{Name: "a", Version: "1.0", Purl: "pkg:maven/g/a@1.0", Language: "java"}, Findings: []Finding{}},
		{Component: Component{Name: "b", Version: "2.0", Purl: "pkg:npm/b@2.0", Language: "javascript"}, Findings: []Finding{}},
	}
	sbom := GenerateCycloneDXSBOM("demo", components, nil, trivyDoc, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if sbom["bomFormat"] != "CycloneDX" || sbom["specVersion"] != "1.5" {
		t.Errorf("sbom 头部不符: %v %v", sbom["bomFormat"], sbom["specVersion"])
	}
	if sbom["serialNumber"] != "urn:uuid:demo-20260102030405" {
		t.Errorf("serialNumber = %v", sbom["serialNumber"])
	}
	comps, _ := sbom["components"].([]map[string]any)
	if len(comps) != 3 { // a, b + 根节点（由边推导）
		t.Fatalf("components = %d, want 3: %+v", len(comps), comps)
	}
	gbA, _ := comps[0]["gb_sbom"].(map[string]any)
	if gbA["hash_source"] != "artifact" {
		t.Errorf("a 应使用 trivy 制品哈希: %v", gbA)
	}
	hashesA, _ := comps[0]["hashes"].([]map[string]any)
	if len(hashesA) != 1 || hashesA[0]["alg"] != "SHA-256" || hashesA[0]["content"] != "deadbeef" {
		t.Errorf("a hashes 不符: %v", comps[0]["hashes"])
	}
	gbB, _ := comps[1]["gb_sbom"].(map[string]any)
	if gbB["hash_source"] != "identity" {
		t.Errorf("b 应使用标识哈希: %v", gbB)
	}
	hashesB, _ := comps[1]["hashes"].([]map[string]any)
	if len(hashesB) != 1 || len(getStr(hashesB[0], "content", "")) != 64 {
		t.Errorf("b 应生成 64 位 sha256: %v", comps[1]["hashes"])
	}
	last := comps[2]
	if last["bom-ref"] != "pkg:generic/demo:root" || last["type"] != "application" {
		t.Errorf("根节点组件不符: %v", last)
	}
	deps, _ := sbom["dependencies"].([]map[string]any)
	if len(deps) != 1 || deps[0]["ref"] != "pkg:generic/demo:root" {
		t.Fatalf("dependencies 不符: %+v", deps)
	}
	targets, _ := deps[0]["dependsOn"].([]string)
	if len(targets) != 1 || targets[0] != "pkg:maven/g/a@1.0" {
		t.Errorf("根依赖边不符: %v", deps[0]["dependsOn"])
	}
}

func TestDirectDependencyRefs(t *testing.T) {
	doc := map[string]any{
		"metadata": map[string]any{"component": map[string]any{"bom-ref": "root"}},
		"components": []any{
			map[string]any{"bom-ref": "manifest", "type": "file", "name": "package-lock.json"},
			map[string]any{"bom-ref": "ref-a", "type": "library", "name": "a", "version": "1.0"},
			map[string]any{"bom-ref": "ref-b", "type": "library", "name": "b", "version": "2.0"},
		},
		"dependencies": []any{
			map[string]any{"ref": "root", "dependsOn": []any{"manifest", "ref-b"}},
			map[string]any{"ref": "manifest", "dependsOn": []any{"ref-a"}},
			map[string]any{"ref": "ref-a", "dependsOn": []any{}},
			map[string]any{"ref": "ref-b", "dependsOn": []any{}},
		},
	}
	refs := DirectDependencyRefs(doc)
	if len(refs) != 2 || !refs["a@1.0"] || !refs["b@2.0"] {
		t.Errorf("直接依赖集合不符: %v", refs)
	}
	if got := DirectDependencyRefs(nil); len(got) != 0 {
		t.Errorf("nil 文档应返回空集合: %v", got)
	}
}

func TestMarshalIndentNoEscape(t *testing.T) {
	data, err := MarshalIndentNoEscape(map[string]any{"html": "<a>&b</a>", "cn": "中文"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, "<a>&b</a>") || !strings.Contains(s, "中文") {
		t.Errorf("不应转义 HTML/中文: %s", s)
	}
	var back map[string]any
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRuleData_MissingDir(t *testing.T) {
	data := LoadRuleData(filepath.Join(t.TempDir(), "nope"))
	if len(data.MissingFiles) != 4 {
		t.Errorf("缺失文件应登记 4 项: %v", data.MissingFiles)
	}
	// 库不可用且 0 命中：cnVuln 阶段应如实报 ran=false + 原因（而非"没问题"）
	cfg := Config{
		ProjectPath: filepath.Join("testdata", "project"),
		OutputDir:   t.TempDir(),
		RulesDir:    filepath.Join(t.TempDir(), "nope"),
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range report.EngineCoverage {
		if s.Stage == "cnVuln" {
			if s.Ran || !strings.Contains(s.Error, "国内漏洞库不可用") {
				t.Errorf("cnVuln 缺库时应 ran=false 且说明原因: %+v", s)
			}
			return
		}
	}
	t.Fatal("缺少 cnVuln 阶段")
}
