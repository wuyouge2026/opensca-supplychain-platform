package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const cdxVEXFixture = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "vulnerabilities": [
    {
      "id": "CVE-2021-44228",
      "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "JNDI not used"},
      "affects": [{"ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]
    },
    {"id": "CVE-2021-23337", "analysis": {"state": "resolved"}},
    {"id": "CVE-2020-8203", "analysis": {"state": "exploitable"}},
    {"id": "CVE-2024-0001", "analysis": {"state": "in_triage"}},
    {"id": "CVE-2021-45105", "analysis": {"state": "resolved_with_pedigree"}},
    {"id": "CVE-2021-45046", "analysis": {"state": "false_positive"}},
    {"id": "CVE-2021-44832", "analysis": {"state": "some_future_state"}}
  ]
}`

const openVEXFixture = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "statements": [
    {
      "vulnerability": {"name": "CVE-2024-0001"},
      "status": "fixed",
      "status_notes": "patched in 2.32.0",
      "products": [{"identifier": "pkg:pypi/requests@2.25.0"}]
    },
    {
      "vulnerability": {"name": "CVE-2021-44228"},
      "status": "not_affected",
      "justification": "component_not_present"
    },
    {
      "vulnerability": {"name": "CVE-2020-8203"},
      "status": "under_investigation",
      "status_notes": "triage"
    }
  ]
}`

func TestParseCycloneDXVEX(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(cdxVEXFixture), &doc); err != nil {
		t.Fatal(err)
	}
	if got := DetectVEXFormat(doc); got != "cyclonedx" {
		t.Fatalf("格式识别 = %q", got)
	}
	idx := ParseCycloneDXVEX(doc)
	cases := map[string]string{
		"CVE-2021-44228": "false_positive",
		"CVE-2021-23337": "closed",
		"CVE-2020-8203":  "open",
		"CVE-2024-0001":  "open",
		"CVE-2021-45105": "closed",
		"CVE-2021-45046": "false_positive",
		"CVE-2021-44832": "open",
	}
	for cve, want := range cases {
		entry, ok := idx[cve]
		if !ok {
			t.Errorf("缺少 %s", cve)
			continue
		}
		if entry.Status != want {
			t.Errorf("%s status = %q, want %q", cve, entry.Status, want)
		}
		if entry.Format != "cyclonedx" {
			t.Errorf("%s format = %q", cve, entry.Format)
		}
	}
	e := idx["CVE-2021-44228"]
	if e.State != "not_affected" || e.Justification != "code_not_reachable" || e.Detail != "JNDI not used" ||
		len(e.Products) != 1 || e.Products[0] != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
		t.Errorf("CVE-2021-44228 entry 字段不符: %+v", e)
	}
}

func TestParseOpenVEX(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(openVEXFixture), &doc); err != nil {
		t.Fatal(err)
	}
	if got := DetectVEXFormat(doc); got != "openvex" {
		t.Fatalf("格式识别 = %q", got)
	}
	idx := ParseOpenVEX(doc)
	if e := idx["CVE-2024-0001"]; e.Status != "closed" || e.Detail != "patched in 2.32.0" || e.Format != "openvex" ||
		len(e.Products) != 1 || e.Products[0] != "pkg:pypi/requests@2.25.0" {
		t.Errorf("fixed 条目不符: %+v", e)
	}
	if e := idx["CVE-2021-44228"]; e.Status != "false_positive" || e.Justification != "component_not_present" {
		t.Errorf("not_affected 条目不符: %+v", e)
	}
	if e := idx["CVE-2020-8203"]; e.Status != "open" || e.State != "under_investigation" || e.Detail != "triage" {
		t.Errorf("under_investigation 条目不符: %+v", e)
	}
}

func TestLoadVEX(t *testing.T) {
	// JSON 字符串
	idx, err := LoadVEX(cdxVEXFixture)
	if err != nil || len(idx) != 7 {
		t.Fatalf("JSON 字符串加载失败: %v (len=%d)", err, len(idx))
	}
	// 文件路径
	path := filepath.Join(t.TempDir(), "vex.json")
	if err := os.WriteFile(path, []byte(openVEXFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err = LoadVEX(path)
	if err != nil || idx["CVE-2024-0001"].Status != "closed" {
		t.Fatalf("文件加载失败: %v", err)
	}
	// 不存在的文件
	if _, err := LoadVEX(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("不存在的 VEX 文件应报错")
	}
	// 无法识别的格式
	if _, err := LoadVEX(`{"hello":"world"}`); err == nil || !containsText(err.Error(), "无法识别的 VEX 格式") {
		t.Errorf("未知格式应报错: %v", err)
	}
	if _, err := LoadVEX("   "); err == nil {
		t.Error("空文档应报错")
	}
}

func containsText(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestApplyVEXToFindings(t *testing.T) {
	idx, err := LoadVEX(openVEXFixture)
	if err != nil {
		t.Fatal(err)
	}
	findings := []Finding{
		func() Finding { // fixed + 产品 purl 命中
			f := vulnFinding("CVE-2024-0001", "high", map[string]any{"purl": "pkg:pypi/requests@2.25.0"})
			return f
		}(),
		func() Finding { // fixed 但 purl 不在 products 中 → 不收窄应用
			f := vulnFinding("CVE-2024-0001", "high", map[string]any{"purl": "pkg:pypi/other@1.0.0"})
			return f
		}(),
		func() Finding { // not_affected，无 products → 直接应用
			f := vulnFinding("CVE-2021-44228", "critical", map[string]any{})
			return f
		}(),
		func() Finding { // under_investigation → 保持 open，仅标注 vex
			f := vulnFinding("CVE-2020-8203", "medium", map[string]any{})
			return f
		}(),
		func() Finding { // 不在 VEX 索引中 → 不动
			f := vulnFinding("CVE-9999-0001", "low", map[string]any{})
			return f
		}(),
		func() Finding { // 非 CVE 发现 → 不动
			f := NewFinding()
			f.RuleID, f.Severity, f.Description = "MALICIOUS_001", "high", "d"
			return f
		}(),
	}
	stats := ApplyVEXToFindings(findings, idx)
	// [0] fixed 应用；[1] 产品 purl 不匹配不发；[2] not_affected 应用；[3] under_investigation 应用
	// [4] 不在索引；[5] 非 CVE → applied=3
	if stats["applied"] != 3 || stats["fixed"] != 1 || stats["not_affected"] != 1 {
		t.Errorf("stats = %v, want applied=3 fixed=1 not_affected=1", stats)
	}
	if findings[0].Status != "closed" {
		t.Errorf("fixed 应置 closed: %q", findings[0].Status)
	}
	if findings[1].Status != "open" || findings[1].ExtraData["vex"] != nil {
		t.Errorf("产品不匹配时不应应用 VEX: %+v", findings[1])
	}
	if findings[2].Status != "false_positive" {
		t.Errorf("not_affected 应置 false_positive: %q", findings[2].Status)
	}
	if findings[3].Status != "open" {
		t.Errorf("under_investigation 应保持 open: %q", findings[3].Status)
	}
	if _, ok := findings[3].ExtraData["vex"]; !ok {
		t.Errorf("under_investigation 应写入 vex 标注: %v", findings[3].ExtraData)
	}
	if findings[4].Status != "open" || findings[4].ExtraData["vex"] != nil {
		t.Errorf("未命中 VEX 的发现不应改动: %+v", findings[4])
	}
	if findings[5].Status != "open" || findings[5].ExtraData["vex"] != nil {
		t.Errorf("非 CVE 发现不应改动: %+v", findings[5])
	}
	// VEX 声明为 closed / false_positive 的发现不再参与评分
	calc := NewScoreCalculator("")
	for i := range findings {
		if findings[i].Status == "closed" || findings[i].Status == "false_positive" {
			if score := calc.ComponentScore([]Finding{findings[i]}); score != 0 {
				t.Errorf("VEX 豁免的发现不应计分: %q -> %v", findings[i].Status, score)
			}
		}
	}
}

// TestScanner_VEXDocumentApplied 验证 VEX 在引擎流水线中生效：
// 把 trivy 的 CVE-2021-23337（lodash）标为 resolved 后，该发现 status=closed 且综合分下降。
func TestScanner_VEXDocumentApplied(t *testing.T) {
	t.Setenv("OPENSCA_LIBPACK_ROOT", "")
	vex := `{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-2021-23337","analysis":{"state":"resolved"}}]}`
	cfg := fixtureScanConfig(t, t.TempDir(), "standard")
	cfg.VEXDocument = vex
	cfg.Now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if report.OverallScore >= 75.1 {
		t.Errorf("VEX 豁免后综合分应下降: %.2f", report.OverallScore)
	}
	foundInAll := false
	for _, f := range report.AllFindings {
		if f.RuleID == "CVE-2021-23337" {
			foundInAll = true
			if f.Status != "closed" {
				t.Errorf("all_findings 中 CVE-2021-23337 status = %q, want closed", f.Status)
			}
			if _, ok := f.ExtraData["vex"]; !ok {
				t.Errorf("all_findings 中缺少 vex 标注: %v", f.ExtraData)
			}
		}
	}
	if !foundInAll {
		t.Fatal("all_findings 缺少 CVE-2021-23337")
	}
	// 组件发现列表同步更新（Python 中共享对象；Go 需要显式同步）
	synced := false
	for _, ec := range report.EnhancedComponents {
		if ec.Component.Name != "lodash" {
			continue
		}
		for _, f := range ec.Findings {
			if f.RuleID == "CVE-2021-23337" {
				synced = true
				if f.Status != "closed" {
					t.Errorf("组件 findings 中 status = %q, want closed", f.Status)
				}
			}
		}
	}
	if !synced {
		t.Error("组件 findings 未找到 CVE-2021-23337")
	}
}

func TestScanner_InvalidVEXRecordsDegradation(t *testing.T) {
	t.Setenv("OPENSCA_LIBPACK_ROOT", "")
	cfg := fixtureScanConfig(t, t.TempDir(), "standard")
	cfg.VEXDocument = `{"not":"vex"}`
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("VEX 失败不应让扫描失败: %v", err)
	}
	degs, _ := report.DetectorStatus["degradations"].([]map[string]any)
	found := false
	for _, d := range degs {
		if d["engine"] == "vex" {
			found = true
		}
	}
	if !found {
		t.Errorf("无效 VEX 应记录降级: %v", degs)
	}
	if report.OverallScore != 68.36 {
		t.Errorf("VEX 未应用时评分应保持不变: %.2f", report.OverallScore)
	}
}
