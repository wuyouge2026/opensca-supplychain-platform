package scan

import "testing"

func TestApplyVEXToFindings_ProductsRequireMatchingPurl(t *testing.T) {
	idx, err := LoadVEX(openVEXFixture)
	if err != nil {
		t.Fatal(err)
	}
	// openVEXFixture 的 CVE-2024-0001 限定了 products=pkg:pypi/requests@2.25.0；
	// Trivy/OSV 合并的 finding 通常不带 purl，不能因为缺 purl 就放宽匹配。
	finding := vulnFinding("CVE-2024-0001", "high", map[string]any{})
	stats := ApplyVEXToFindings([]Finding{finding}, idx)
	if stats["applied"] != 0 || finding.Status != "open" || finding.ExtraData["vex"] != nil {
		t.Fatalf("missing purl must not be exempted by product-scoped VEX: stats=%v finding=%+v", stats, finding)
	}
}
