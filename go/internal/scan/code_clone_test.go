package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCodeClone_IntraProjectClone(t *testing.T) {
	project := t.TempDir()
	body := "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu\n" +
		"nu xi omicron pi rho sigma tau upsilon phi chi psi omega\n"
	if err := os.WriteFile(filepath.Join(project, "a.py"), []byte("import os\n"+body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "b.py"), []byte("import os\n"+body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "c.py"), []byte("def totally_different():\n    return 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 纯配置类文件默认不参与克隆采样（FP-CLONE-01）
	cfgText := "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
	_ = os.WriteFile(filepath.Join(project, "x.yaml"), []byte(cfgText), 0o644)
	_ = os.WriteFile(filepath.Join(project, "y.yaml"), []byte(cfgText), 0o644)

	clones, method, err := RunCodeClone(project, "")
	if err != nil {
		t.Fatalf("RunCodeClone: %v", err)
	}
	if method != "minhash" {
		t.Errorf("method = %q", method)
	}
	if len(clones) != 1 {
		t.Fatalf("期望 1 条项目内克隆（配置类文件应跳过），实际 %d: %+v", len(clones), clones)
	}
	c := clones[0]
	if c["match_type"] != "intra_project_clone" || c["component_name"] != "a.py" || !strings.Contains(getStr(c, "file_path", ""), "↔") || c["confidence"] != float64(1) {
		t.Errorf("克隆条目不符: %+v", c)
	}
	if !strings.Contains(getStr(c, "description", ""), "项目内文件克隆") || !strings.Contains(getStr(c, "evidence", ""), "minhash_similarity=1.000") {
		t.Errorf("描述/证据不符: %+v", c)
	}
}

func TestRunCodeClone_FingerprintMatch(t *testing.T) {
	project := t.TempDir()
	src := "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt\n"
	if err := os.WriteFile(filepath.Join(project, "lib.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	sig := cloneMinHash(filepath.Join(project, "lib.py"))
	if len(sig) == 0 {
		t.Fatal("MinHash 签名为空")
	}
	hashes := make([]uint32, 0, len(sig))
	for v := range sig {
		hashes = append(hashes, v)
	}
	fpPath := filepath.Join(t.TempDir(), "fingerprints.json")
	raw, _ := json.Marshal(map[string][]uint32{"known/pkg": hashes})
	if err := os.WriteFile(fpPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	clones, _, err := RunCodeClone(project, fpPath)
	if err != nil {
		t.Fatalf("RunCodeClone: %v", err)
	}
	if len(clones) != 1 || clones[0]["match_type"] != "minhash_fingerprint" || clones[0]["component_name"] != "known/pkg" || clones[0]["confidence"] != float64(1) {
		t.Errorf("指纹匹配结果不符: %+v", clones)
	}
	if !strings.Contains(getStr(clones[0], "description", ""), "known/pkg") || !strings.Contains(getStr(clones[0], "evidence", ""), "minhash_similarity=1.000") {
		t.Errorf("描述/证据不符: %+v", clones[0])
	}
}

func TestRunCodeClone_NotDirectory(t *testing.T) {
	if _, _, err := RunCodeClone(filepath.Join(t.TempDir(), "missing"), ""); err == nil {
		t.Error("项目路径不存在应报错")
	}
}

func TestMergeCodeCloneFindings(t *testing.T) {
	calc := NewScoreCalculator("")
	items := []map[string]any{
		{"component_name": "lodash", "component_version": "", "match_type": "minhash_fingerprint", "file_path": "/proj/src/a.js", "confidence": 0.8, "description": "d1", "evidence": "e1"},
		{"component_name": "foo-bar.v1", "component_version": "1.2.3", "match_type": "package_ref", "file_path": "/proj/x.js", "confidence": 0.5, "description": "d2", "evidence": "e2"},
		{"component_name": "a.py", "component_version": "", "match_type": "intra_project_clone", "file_path": "/proj/a.py ↔ /proj/b.py", "confidence": 0.9, "description": "d3", "evidence": "e3"},
		{"component_name": "MIT", "component_version": "", "match_type": "license_header", "file_path": "/proj/c.py", "confidence": 0.6, "description": "skip"},
	}
	findings := MergeCodeCloneFindings(items, calc)
	if len(findings) != 3 {
		t.Fatalf("license_header 应跳过，期望 3 条，实际 %d", len(findings))
	}
	f0 := findings[0]
	if f0.RuleID != "CODE_CLONE_LODASH" || f0.RuleName != "CodeClone: lodash" || f0.Category != "code_clone" ||
		f0.Severity != "medium" || !strings.HasPrefix(f0.Description, "[CodeClone] ") || f0.ComponentName != "a.js" {
		t.Errorf("fingerprint finding 不符: %+v", f0)
	}
	if f0.ExtraData["source"] != "code-clone" || f0.ExtraData["match_type"] != "minhash_fingerprint" || !strings.Contains(f0.Recommendation, "高度相似") {
		t.Errorf("fingerprint extra/recommendation 不符: %+v", f0)
	}
	// 低置信度指纹 → low
	if low := MergeCodeCloneFindings([]map[string]any{{"component_name": "x", "match_type": "minhash_fingerprint", "file_path": "f", "confidence": 0.5}}, calc); len(low) != 1 || low[0].Severity != "low" {
		t.Errorf("低置信度指纹应为 low: %+v", low)
	}
	if findings[1].RuleID != "CODE_CLONE_FOO_BAR_V1" || findings[1].Severity != "medium" || !strings.Contains(findings[1].Recommendation, "包引用") {
		t.Errorf("package_ref finding 不符: %+v", findings[1])
	}
	if findings[2].Severity != "info" || !strings.Contains(findings[2].Recommendation, "公共模块") {
		t.Errorf("intra clone finding 不符: %+v", findings[2])
	}
}
