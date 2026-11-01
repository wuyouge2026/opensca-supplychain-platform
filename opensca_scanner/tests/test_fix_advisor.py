"""G-05 精确版本升级建议单元测试。"""

import pytest

from opensca_scanner.core.fix_advisor import (
    bump_patch,
    same_major,
    suggest_for_component,
    suggest_upgrade,
)


class TestBumpPatch:
    def test_simple(self):
        assert bump_patch("2.14.1") == "2.14.2"
        assert bump_patch("2.0") == "2.1"
        # "0-jre" 非纯数字段不可递增 → 回退到前一段（30→31），恰好与 guava 实际版本序列一致
        assert bump_patch("30.0-jre") == "31.0-jre"

    def test_empty(self):
        assert bump_patch("") is None


class TestSameMajor:
    def test_basic(self):
        assert same_major("2.14.1", "2.15.0") is True
        assert same_major("2.14.1", "3.0.0") is False


class TestSuggestUpgrade:
    def test_current_not_affected_none(self):
        # log4j 2.14.1 不在 CVE-2020-9488 的区间内
        out = suggest_upgrade("[2.0.0,2.3.2)||[2.4.0,2.12.3)||[2.13.0,2.13.2)", "2.14.1")
        assert out["strategy"] == "none"
        assert "无需升级" in out["reason"]

    def test_minimal_bump_open_high(self):
        # 2.12.2 在 [2.4.0,2.12.3) 内 → 首个安全版本 2.12.3（右开边界本身安全）
        out = suggest_upgrade("[2.4.0,2.12.3)", "2.12.2")
        assert out["strategy"] == "minimal-bump"
        assert out["suggested_version"] == "2.12.3"
        assert out["same_major"] is True

    def test_minimal_bump_inclusive_high(self):
        # (1.0,2.0] 含 2.0 → 2.0 不安全 → 2.0.1
        out = suggest_upgrade("(1.0,2.0]", "2.0")
        assert out["strategy"] == "minimal-bump"
        assert out["suggested_version"] == "2.0.1"

    def test_union_ranges_skips_gap(self):
        # 受影响 [2.0,2.3) ∪ [2.4,2.5)，当前 2.2 → 2.3 落在缝隙里安全
        out = suggest_upgrade("[2.0,2.3)||[2.4,2.5)", "2.2")
        assert out["strategy"] == "minimal-bump"
        assert out["suggested_version"] == "2.3"

    def test_unbounded_lower_suggests_ceiling(self):
        # 回归（version_range low==* 短路 bug 修复后）：[*,2.3.2) 的 1.0 → 首个安全版本 2.3.2
        out = suggest_upgrade("[*,2.3.2)", "1.0")
        assert out["strategy"] == "minimal-bump"
        assert out["suggested_version"] == "2.3.2"

    def test_fully_unbounded_manual(self):
        out = suggest_upgrade("*", "1.0")
        assert out["strategy"] == "manual"
        assert "无界" in out["reason"]

    def test_unparseable_manual(self):
        out = suggest_upgrade("not-a-range", "1.0")
        assert out["strategy"] == "manual"


class TestSuggestForComponent:
    def test_multi_cve_union(self):
        vulns = [
            {"cve_id": "CVE-2020-9488", "affected_version": "[2.0.0,2.3.2)"},
            {"cve_id": "CVE-2021-44228", "affected_version": "[2.0.0,2.15.0)"},
        ]
        out = suggest_for_component("log4j-core", "2.13.1", vulns)
        # 并集后 2.13.1 受影响，首个安全版本 2.15.0
        assert out["strategy"] == "minimal-bump"
        assert out["suggested_version"] == "2.15.0"
        assert "CVE-2021-44228" in out["cves"]

    def test_no_ranges_manual(self):
        out = suggest_for_component("x", "1.0", [{"cve_id": "CVE-1", "affected_version": ""}])
        assert out["strategy"] == "manual"
