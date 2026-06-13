"""版本范围解析器单元测试。"""

import pytest

from opensca_scanner.core.version_range import (
    VersionRange,
    compare_versions,
)


class TestCompareVersions:
    """版本比较函数测试。"""

    def test_equal_versions(self):
        """测试相等版本。"""
        assert compare_versions("1.0.0", "1.0.0") == 0
        assert compare_versions("2.0", "2.0") == 0

    def test_less_than(self):
        """测试小于。"""
        assert compare_versions("1.0.0", "2.0.0") == -1
        assert compare_versions("1.9", "2.0") == -1
        assert compare_versions("1.0.0", "1.0.1") == -1

    def test_greater_than(self):
        """测试大于。"""
        assert compare_versions("2.0.0", "1.0.0") == 1
        assert compare_versions("2.0", "1.9") == 1

    def test_different_segment_lengths(self):
        """测试不同段数的版本号比较。"""
        assert compare_versions("1.0", "1.0.0") == 0  # 缺失段补 0
        assert compare_versions("1.0", "1.0.1") == -1
        assert compare_versions("1.0.1", "1.0") == 1
        assert compare_versions("1.0.0.0", "1.0") == 0

    def test_prerelease_versions(self):
        """测试预发布版本比较。"""
        assert compare_versions("2.0.0-beta", "2.0.0") == -1
        assert compare_versions("2.0.0-alpha", "2.0.0-beta") == -1
        assert compare_versions("2.0.0", "2.0.0-beta") == 1
        assert compare_versions("2.0.0-beta9", "2.0.0-beta10") == -1

    def test_wildcard(self):
        """测试通配符比较。"""
        assert compare_versions("*", "1.0.0") == 0
        assert compare_versions("1.0.0", "*") == 0

    def test_empty_raises(self):
        """测试空版本号抛出 ValueError。"""
        with pytest.raises(ValueError):
            compare_versions("", "1.0.0")
        with pytest.raises(ValueError):
            compare_versions("1.0.0", "")


class TestVersionRangeParse:
    """VersionRange 解析测试。"""

    def test_closed_interval(self):
        """测试闭区间 [1.0,2.0]。"""
        vr = VersionRange.parse("[1.0,2.0]")
        assert vr.contains("1.0")
        assert vr.contains("1.5")
        assert vr.contains("2.0")
        assert not vr.contains("0.9")
        assert not vr.contains("2.1")

    def test_open_interval(self):
        """测试开区间 (1.0,2.0)。"""
        vr = VersionRange.parse("(1.0,2.0)")
        assert not vr.contains("1.0")
        assert vr.contains("1.5")
        assert not vr.contains("2.0")

    def test_left_closed_right_open(self):
        """测试左闭右开 [1.0,2.0)。"""
        vr = VersionRange.parse("[1.0,2.0)")
        assert vr.contains("1.0")
        assert vr.contains("1.9")
        assert not vr.contains("2.0")

    def test_left_open_right_closed(self):
        """测试左开右闭 (1.0,2.0]。"""
        vr = VersionRange.parse("(1.0,2.0]")
        assert not vr.contains("1.0")
        assert vr.contains("1.5")
        assert vr.contains("2.0")

    def test_exact_match(self):
        """测试精确匹配 [1.0]。"""
        vr = VersionRange.parse("[1.0]")
        assert vr.contains("1.0")
        assert not vr.contains("1.1")
        assert not vr.contains("0.9")

    def test_union_intervals(self):
        """测试并集 [1.0,2.0)||[3.0,4.0)。"""
        vr = VersionRange.parse("[1.0,2.0)||[3.0,4.0)")
        assert vr.contains("1.0")
        assert vr.contains("1.5")
        assert not vr.contains("2.0")
        assert vr.contains("3.0")
        assert vr.contains("3.5")
        assert not vr.contains("4.0")
        assert not vr.contains("2.5")

    def test_wildcard(self):
        """测试通配符 *。"""
        vr = VersionRange.parse("*")
        assert vr.contains("1.0.0")
        assert vr.contains("999.999.999")
        assert vr.contains("0.0.1-alpha")

    def test_complex_union(self):
        """测试复杂并集 [2.0-beta9,2.12.2)||[2.13.0,2.15.0)。"""
        vr = VersionRange.parse("[2.0-beta9,2.12.2)||[2.13.0,2.15.0)")
        assert vr.contains("2.14.1")
        assert vr.contains("2.0-beta9")
        assert vr.contains("2.12.1")
        assert not vr.contains("2.12.2")
        assert vr.contains("2.13.0")
        assert not vr.contains("2.15.0")
        assert not vr.contains("1.0.0")

    def test_semver_prerelease_in_range(self):
        """测试预发布版本在范围中。"""
        vr = VersionRange.parse("[2.0.0,3.0.0)")
        assert vr.contains("2.0.0-beta")
        assert vr.contains("2.5.0")

    def test_empty_spec_raises(self):
        """测试空表达式抛出 ValueError。"""
        with pytest.raises(ValueError):
            VersionRange.parse("")
        with pytest.raises(ValueError):
            VersionRange.parse("   ")

    def test_invalid_format_raises(self):
        """测试非法格式抛出 ValueError。"""
        with pytest.raises(ValueError):
            VersionRange.parse("not-a-range")
        with pytest.raises(ValueError):
            VersionRange.parse("1.0,2.0")
        with pytest.raises(ValueError):
            VersionRange.parse("[1.0,2.0")

    def test_contains_empty_version(self):
        """测试空版本号返回 False。"""
        vr = VersionRange.parse("[1.0,2.0]")
        assert not vr.contains("")
        assert not vr.contains("   ")

    def test_boundary_values(self):
        """测试边界值。"""
        vr = VersionRange.parse("[1.0,2.0]")
        assert vr.contains("1.0")
        assert vr.contains("2.0")

        vr_open = VersionRange.parse("(1.0,2.0)")
        assert not vr_open.contains("1.0")
        assert not vr_open.contains("2.0")

    def test_three_segment_versions(self):
        """测试三段版本号 [1.2.3,2.3.4]。"""
        vr = VersionRange.parse("[1.2.3,2.3.4]")
        assert vr.contains("1.2.3")
        assert vr.contains("2.0.0")
        assert vr.contains("2.3.4")
        assert not vr.contains("2.3.5")
        assert not vr.contains("1.2.2")

    def test_four_segment_versions(self):
        """测试四段版本号 [1.2.3.4,1.2.3.5]。"""
        vr = VersionRange.parse("[1.2.3.4,1.2.3.5]")
        assert vr.contains("1.2.3.4")
        assert vr.contains("1.2.3.5")
        assert not vr.contains("1.2.3.6")
        assert not vr.contains("1.2.3.3")

    def test_open_low_bound(self):
        """测试左端无下界 (,2.0]。"""
        vr = VersionRange.parse("(,2.0]")
        assert vr.contains("0.1")
        assert vr.contains("2.0")
        assert not vr.contains("2.1")

    def test_open_high_bound(self):
        """测试右端无上界 [1.0,)。"""
        vr = VersionRange.parse("[1.0,)")
        assert vr.contains("1.0")
        assert vr.contains("100.0")
        assert not vr.contains("0.9")

    def test_real_world_log4shell(self):
        """测试 Log4Shell 实际版本范围。"""
        vr = VersionRange.parse("[2.0-beta9,2.12.2)||[2.13.0,2.15.0)")
        assert vr.contains("2.14.1")  # 受影响的版本
        assert vr.contains("2.0-beta9")  # 边界值
        assert vr.contains("2.12.1")  # 在范围内
        assert not vr.contains("2.12.2")  # 右边界（开区间）
        assert vr.contains("2.13.0")  # 左边界（闭区间）
        assert vr.contains("2.14.0")  # 在范围内
        assert not vr.contains("2.15.0")  # 右边界（开区间）
        assert not vr.contains("2.17.0")  # 修复版本
        assert not vr.contains("1.0.0")  # 不受影响
