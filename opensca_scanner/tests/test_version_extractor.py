"""增强版版本范围匹配测试。"""

import pytest

from opensca_scanner.core.nlp.version_extractor import (
    VersionRangeExtractor,
    _parse_semver,
    _compare_semver_tuples,
    _tuple_to_str,
    _parse_semver_or_high,
)


class TestSemverParsing:
    """语义化版本解析测试。"""

    def test_parse_basic(self):
        """基本 semver 解析。"""
        result = _parse_semver("1.2.3")
        assert result == (1, 2, 3, (), "")

    def test_parse_two_segments(self):
        """二段版本号解析（补零）。"""
        result = _parse_semver("1.2")
        assert result == (1, 2, 0, (), "")

    def test_parse_prerelease(self):
        """预发布版本解析。"""
        result = _parse_semver("1.0.0-alpha.1")
        assert result[0] == 1
        assert result[1] == 0
        assert result[2] == 0
        assert len(result[3]) == 2  # ("str", "alpha"), ("num", 1)
        assert result[3][0] == ("str", "alpha")
        assert result[3][1] == ("num", 1)

    def test_parse_build_metadata(self):
        """build metadata 解析。"""
        result = _parse_semver("1.0.0+build.2024")
        assert result[0] == 1
        assert result[1] == 0
        assert result[2] == 0
        assert result[4] == "build.2024"
        assert result[3] == ()  # 无 pre-release

    def test_parse_prerelease_with_build(self):
        """预发布+构建元数据解析。"""
        result = _parse_semver("2.0.0-rc.1+build123")
        assert result[0] == 2
        assert result[3][0] == ("str", "rc")
        assert result[3][1] == ("num", 1)

    def test_parse_empty_returns_none(self):
        """空字符串返回 None。"""
        assert _parse_semver("") is None
        assert _parse_semver("  ") is None

    def test_parse_alpha_only(self):
        """纯字母版本（如 beta）。"""
        assert _parse_semver("beta") is None

    def test_parse_single_number(self):
        """单数字版本。"""
        result = _parse_semver("1")
        assert result == (1, 0, 0, (), "")


class TestSemverComparison:
    """语义化版本比较测试。"""

    def test_equal(self):
        """相等版本。"""
        a = _parse_semver("1.0.0")
        b = _parse_semver("1.0.0")
        assert _compare_semver_tuples(a, b) == 0

    def test_less_than(self):
        """小于。"""
        a = _parse_semver("1.0.0")
        b = _parse_semver("2.0.0")
        assert _compare_semver_tuples(a, b) == -1

    def test_greater_than(self):
        """大于。"""
        a = _parse_semver("3.0.0")
        b = _parse_semver("2.0.0")
        assert _compare_semver_tuples(a, b) == 1

    def test_prerelease_less_than_release(self):
        """预发布版本 < 正式版本。"""
        a = _parse_semver("2.0.0-beta")
        b = _parse_semver("2.0.0")
        assert _compare_semver_tuples(a, b) == -1

    def test_release_greater_than_prerelease(self):
        """正式版本 > 预发布版本。"""
        a = _parse_semver("2.0.0")
        b = _parse_semver("2.0.0-rc.1")
        assert _compare_semver_tuples(a, b) == 1

    def test_alpha_less_than_beta(self):
        """alpha < beta。"""
        a = _parse_semver("1.0.0-alpha")
        b = _parse_semver("1.0.0-beta")
        assert _compare_semver_tuples(a, b) == -1

    def test_beta_less_than_rc(self):
        """beta < rc。"""
        a = _parse_semver("1.0.0-beta")
        b = _parse_semver("1.0.0-rc")
        assert _compare_semver_tuples(a, b) == -1

    def test_numeric_prerelease(self):
        """数值预发布比较。"""
        a = _parse_semver("1.0.0-beta9")
        b = _parse_semver("1.0.0-beta10")
        assert _compare_semver_tuples(a, b) == -1

    def test_build_metadata_ignored(self):
        """build metadata 不影响比较。"""
        a = _parse_semver("1.0.0+build1")
        b = _parse_semver("1.0.0+build2")
        # build metadata 应该被忽略，两个版本相等
        assert _compare_semver_tuples(a, b) == 0

    def test_precedence_different_major(self):
        """不同 major 版本比较。"""
        a = _parse_semver("2.0.0-alpha")
        b = _parse_semver("1.0.0")
        assert _compare_semver_tuples(a, b) == 1  # major 优先


class TestVersionRangeExtractorEnhanced:
    """增强版版本范围提取测试。"""

    def setup(self):
        self.extractor = VersionRangeExtractor()

    def test_semver_parse_basic(self):
        """基本 semver 解析。"""
        extractor = VersionRangeExtractor()
        assert extractor.is_version_affected("1.5.0", [{"start": "1.0.0", "end": "2.0.0"}])
        assert not extractor.is_version_affected("3.0.0", [{"start": "1.0.0", "end": "2.0.0"}])

    def test_version_affected_semver(self):
        """semver 版本受影响判断。"""
        extractor = VersionRangeExtractor()
        assert extractor.is_version_affected("1.5.0", [{"start": "1.0.0", "end": "2.0.0"}])
        assert not extractor.is_version_affected("3.0.0", [{"start": "1.0.0", "end": "2.0.0"}])

    def test_version_affected_prerelease(self):
        """预发布版本在区间中的判断。"""
        extractor = VersionRangeExtractor()
        # 2.0.0-beta 应该在 [2.0.0-beta, 3.0.0) 中
        assert extractor.is_version_affected("2.0.0-beta", [{"start": "2.0.0-beta", "end": "3.0.0"}])
        # 2.0.0-beta 不在 [3.0.0, 4.0.0) 中
        assert not extractor.is_version_affected("2.0.0-beta", [{"start": "3.0.0", "end": "4.0.0"}])

    def test_version_affected_two_segments(self):
        """不等长版本比较（补零）。"""
        extractor = VersionRangeExtractor()
        assert extractor.is_version_affected("1.5", [{"start": "1.0.0", "end": "2.0.0"}])
        assert extractor.is_version_affected("1.5.0", [{"start": "1.0", "end": "2.0"}])

    def test_version_affected_no_ranges(self):
        """无区间返回 False。"""
        extractor = VersionRangeExtractor()
        assert not extractor.is_version_affected("1.0.0", [])

    def test_merge_ranges_overlap(self):
        """重叠区间合并。"""
        extractor = VersionRangeExtractor()
        merged = extractor._merge_ranges([
            {"start": "1.0.0", "end": "2.0.0"},
            {"start": "1.5.0", "end": "3.0.0"},
        ])
        assert len(merged) == 1
        assert merged[0]["start"] == "1.0.0"
        assert merged[0]["end"] == "3.0.0"

    def test_merge_ranges_disjoint(self):
        """不相交区间不合并。"""
        extractor = VersionRangeExtractor()
        merged = extractor._merge_ranges([
            {"start": "1.0.0", "end": "2.0.0"},
            {"start": "3.0.0", "end": "4.0.0"},
        ])
        assert len(merged) == 2

    def test_merge_ranges_adjacent(self):
        """相邻区间合并。"""
        extractor = VersionRangeExtractor()
        merged = extractor._merge_ranges([
            {"start": "1.0.0", "end": "2.0.0"},
            {"start": "2.0.0", "end": "3.0.0"},
        ])
        # 2.0.0 是公共端点，应合并
        assert len(merged) == 1

    def test_merge_ranges_empty(self):
        """空列表合并。"""
        extractor = VersionRangeExtractor()
        assert extractor._merge_ranges([]) == []

    def test_extract_cn_range_with_versions(self):
        """中文范围描述提取。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("影响版本：1.0版本至2.0版本")
        assert len(result["affected_ranges"]) > 0

    def test_extract_english_comparison(self):
        """英文比较符号提取。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Versions >= 1.0.0, < 2.0.0 are affected")
        assert len(result["affected_ranges"]) > 0

    def test_extract_with_prerelease(self):
        """预发布版本描述提取。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Affects versions 1.0.0-alpha through 1.0.0-rc.1")
        assert len(result["affected_ranges"]) > 0

    def test_extract_cache_hit(self):
        """缓存命中。"""
        extractor = VersionRangeExtractor()
        result1 = extractor.extract("Test description")
        result2 = extractor.extract("Test description")
        assert result1 is result2  # 同一对象

    def test_confidence_high(self):
        """高置信度当同时包含区间和修复版本时。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("versions 1.0.0 through 2.0.0, fixed in 2.0.1")
        assert result["confidence"] == "high"

    def test_confidence_medium(self):
        """只有区间时置信度为 medium。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("versions 1.0.0 through 2.0.0")
        assert result["confidence"] == "medium"

    def test_confidence_low(self):
        """无信息时置信度为 low。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("")
        assert result["confidence"] == "low"

    def test_extract_em_dash_range(self):
        """em-dash 范围。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Affects versions 1.0.0 \u2013 2.0.0")
        affected = result["affected_ranges"]
        assert len(affected) > 0

    def test_extract_up_to(self):
        """"up to" 模式。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Affects all versions up to 1.2.3")
        affected = result["affected_ranges"]
        assert len(affected) > 0
        # up to 1.2.3 → start: 0, end: 1.2.3
        assert affected[0]["start"] == "0" or affected[0]["start"] == "0.0.0"
        assert affected[0]["end"] in ("1.2.3", "1.2.3")

    def test_extract_or_earlier(self):
        """"or earlier" 模式。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Version 1.0.0 or earlier")
        affected = result["affected_ranges"]
        assert len(affected) > 0
        assert affected[0]["end"] == "1.0.0"

    def test_extract_greater_than(self):
        """> X 模式。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Versions > 1.0.0 are affected")
        affected = result["affected_ranges"]
        assert len(affected) > 0

    def test_extract_cn_from_version(self):
        """中文"从X版本开始"。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("从1.5版本开始受影响")
        affected = result["affected_ranges"]
        assert len(affected) > 0

    def test_extract_cn_higher_than(self):
        """中文"高于/大于"。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("高于1.0版本的都受影响")
        affected = result["affected_ranges"]
        assert len(affected) > 0

    def test_extract_cn_affected_version(self):
        """中文"影响版本"。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("影响版本：1.0.0")
        assert len(result["raw_matches"]) > 0

    def test_extract_cache_diff_key(self):
        """不同 key 缓存不命中。"""
        extractor = VersionRangeExtractor()
        result1 = extractor.extract("Description one")
        result2 = extractor.extract("Description two")
        assert result1 is not result2

    def test_clear_cache(self):
        """清空缓存。"""
        extractor = VersionRangeExtractor()
        result1 = extractor.extract("Cache test")
        extractor.clear_cache()
        result2 = extractor.extract("Cache test")
        # 清空缓存后应返回新对象
        assert result1 is not result2

    def test_tuple_to_str(self):
        """元组转字符串。"""
        assert _tuple_to_str((1, 2, 3, (), "")) == "1.2.3"

    def test_tuple_to_str_with_prerelease(self):
        """带 pre-release 的元组转字符串。"""
        t = (1, 0, 0, (("str", "alpha"), ("num", 1)), "")
        assert _tuple_to_str(t) == "1.0.0-alpha.1"

    def test_parse_semver_or_high(self):
        """_parse_semver_or_high 工具函数。"""
        assert _parse_semver_or_high("1.0.0") == (1, 0, 0, (), "")
        # 无效版本返回高版本哨兵
        result = _parse_semver_or_high("invalid")
        assert result[0] == 999

    def test_exclusive_end_boundary(self):
        """排他性区间下界测试。"""
        extractor = VersionRangeExtractor()
        # < 2.0.0 相当于 exclusive_end
        ranges = [{"start": "0", "end": "2.0.0", "exclusive_end": True}]
        assert extractor.is_version_affected("1.9.9", ranges)
        assert not extractor.is_version_affected("2.0.0", ranges)

    def test_exclusive_start_boundary(self):
        """排他性区间上界测试。"""
        extractor = VersionRangeExtractor()
        # > 1.0.0 相当于 exclusive_start
        ranges = [{"start": "1.0.0", "end": "999.999.999", "exclusive_start": True}]
        assert extractor.is_version_affected("1.0.1", ranges)
        assert not extractor.is_version_affected("1.0.0", ranges)

    def test_merge_ranges_with_exclusive(self):
        """合并含排他标志的区间。"""
        extractor = VersionRangeExtractor()
        merged = extractor._merge_ranges([
            {"start": "1.0.0", "end": "2.0.0"},
            {"start": "2.0.0", "end": "3.0.0", "exclusive_end": True},
        ])
        assert len(merged) == 1

    def test_extract_versions_and(self):
        """"versions X and Y" 模式。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("versions 1.0.0 and 2.0.0")
        # 这个模式可能被误匹配为 range，取决于是否包含 versions
        # 至少要有 raw_matches
        assert len(result["raw_matches"]) > 0

    def test_extract_with_build_metadata(self):
        """包含 build metadata 的版本提取。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Affects version 1.0.0+build.1, fixed in 1.0.1")
        assert len(result["fixed_versions"]) > 0

    def test_extract_until(self):
        """"until X" 模式。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("Affected until 2.0.0")
        affected = result["affected_ranges"]
        assert len(affected) > 0
        assert affected[0]["end"] == "2.0.0"

    def test_extract_cn_lower_than(self):
        """中文"低于/小于"。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("低于2.0版本受影响")
        affected = result["affected_ranges"]
        assert len(affected) > 0

    def test_extract_cn_affected_range(self):
        """中文"影响范围"前缀。"""
        extractor = VersionRangeExtractor()
        result = extractor.extract("影响范围：1.0.0")
        assert len(result["raw_matches"]) > 0

    def test_is_version_affected_with_prerelease_in_range(self):
        """预发布版本在区间判断（区间本身是正式版本）。"""
        extractor = VersionRangeExtractor()
        # 2.0.0-beta 在 [1.0.0, 3.0.0) 中
        assert extractor.is_version_affected("2.0.0-beta", [{"start": "1.0.0", "end": "3.0.0"}])

    def test_is_version_affected_exact_match(self):
        """精确边界匹配。"""
        extractor = VersionRangeExtractor()
        assert extractor.is_version_affected("1.0.0", [{"start": "1.0.0", "end": "1.0.0"}])
        assert not extractor.is_version_affected("1.0.1", [{"start": "1.0.0", "end": "1.0.0"}])
