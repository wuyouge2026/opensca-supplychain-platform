"""漏洞版本范围提取器。

从 CVE/vulnerability 描述文本中提取影响版本区间和修复版本，
用于增强漏洞匹配精度，减少误报。
"""

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

# 常见版本提取模式
VERSION_PATTERNS = [
    # "versions X through Y" / "X through Y"
    (r"versions?\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s+through\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "range"),
    # "before X"
    (r"before\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "before"),
    # "prior to X"
    (r"prior\s+to\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "before"),
    # "X and earlier"
    (r"([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s+and\s+earlier", "range_end"),
    # "X and prior" / "X and previous"
    (r"([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s+and\s+(prior|previous|earlier)", "range_end"),
    # "fixed in version X"
    (r"fixed\s+in\s+(version\s+)?([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "fixed"),
    # "introduced in X"
    (r"introduced\s+in\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "introduced"),
    # "affects X"
    (r"affects\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "affected"),
    # "in X (inclusive) through Y (inclusive)"
    (r"in\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s+\(inclusive\)\s+through\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s+\(inclusive\)", "range"),
    # "< X" / "<= X"
    (r"(<|<=)\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "comparison_lt"),
    # ">= X, < Y"
    (r">=\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*[,;]?\s*<\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "range"),
    # "X – Y" (em-dash / en-dash range)
    (r"([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*[–\-]\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "range"),
    # "versions X and Y"
    (r"versions?\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*(?:and|,)\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "range"),
    # "> X" / ">= X"
    (r"(>|>=)\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "comparison_gt"),
    # "X <= Y"
    (r"([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*(?:<|<=)\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "range"),
    # "all versions from X"
    (r"all\s+versions?\s+(?:from\s+)?([\d]+\.[\d]+[\d\.a-zA-Z\-]*)(?:\s+to|\s*[–\-]\s*|(?:\s+and\s+above))", "range_start"),
    # "up to X"
    (r"up\s+to\s+(?:and\s+including\s+)?([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "before"),
    # "until X"
    (r"until\s+([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "before"),
    # "X or earlier/older/below"
    (r"([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s+or\s+(?:earlier|older|below)", "range_end"),
    # generic version number (including pre-release)
    (r"(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9.]+)?)", "version_only"),
]

# 中文 CVE 描述模式
CN_PATTERNS = [
    (r"影响版本\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*(?:至|到|~|到)\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "range"),
    (r"(?:在|于)\s*([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*(?:之前|前|以下|及以下|版本)", "before"),
    (r"(?:修复|已修复|修复于)\s*(?:版本\s*)?([\d]+\.[\d]+[\d\.a-zA-Z\-]*)", "fixed"),
    (r"(?:版本\s*)([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*(?:及以上|及之后|以后|及更高版本)", "range_start"),
    (r"(?:在\s*)([\d]+\.[\d]+[\d\.a-zA-Z\-]*)\s*(?:中引入|引入)", "introduced"),
    # "X版本至Y版本"
    (r"[\u4e00-\u9fff]*?(\d+[\d\.\-]*)\s*(?:版本|版)\s*(?:至|到|~)\s*[\u4e00-\u9fff]*?(\d+[\d\.\-]*)", "range"),
    # "从X版本开始"
    (r"(?:在|从)\s*(\d+[\d\.\-]*)\s*(?:版本|版)\s*(?:开始|起)", "range_start"),
    # "高于/大于(等于)X"
    (r"(?:高于|大于)\s*(?:等于\s*)?(\d+[\d\.\-]*)", "comparison_gt"),
    # "低于/小于(等于)X"
    (r"(?:低于|小于)\s*(?:等于\s*)?(\d+[\d\.\-]*)", "comparison_lt"),
    # "影响范围/影响版本：X"
    (r"(?:影响范围|影响版本)\s*(?::|：)?\s*(\d+[\d\.\-]*)", "affected"),
]


def _parse_semver(version: str) -> tuple | None:
    """解析语义化版本号，返回可比较的元组。

    支持格式：
    - X.Y.Z
    - X.Y.Z-alpha/beta/rc.N
    - X.Y.Z+build
    - X.Y.Z-pre+build

    Returns:
        (major, minor, patch, pre_release_tuple, build_metadata) or None
    """
    if not version or not version.strip():
        return None

    version = version.strip()
    # 通配符匹配所有
    if version == "*":
        return None

    pattern = r'^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[\.\-]([a-zA-Z0-9.]+))?(?:\+([a-zA-Z0-9.]+))?'
    m = re.match(pattern, version)
    if not m:
        return None

    major = int(m.group(1))
    minor = int(m.group(2) or 0)
    patch = int(m.group(3) or 0)
    pre = m.group(4) or ""
    build = m.group(5) or ""

    # pre-release 按点号分隔后，每个部分再拆分为字母/数字段
    pre_parts = []
    if pre:
        for part in pre.split("."):
            # 将 "beta9" 拆分为 ("str","beta"), ("num",9)
            for sub in re.findall(r'[0-9]+|[a-zA-Z]+', part):
                try:
                    pre_parts.append(("num", int(sub)))
                except ValueError:
                    pre_parts.append(("str", sub))

    return (major, minor, patch, tuple(pre_parts), build)


def _tuple_to_str(t: tuple) -> str:
    """将版本元组转回字符串。"""
    if t[3]:  # 有 pre-release
        pre_str = "-" + ".".join(str(p[1]) for p in t[3])
    else:
        pre_str = ""
    return f"{t[0]}.{t[1]}.{t[2]}{pre_str}"


def _parse_semver_or_high(version: str) -> tuple:
    """解析版本号，解析失败则返回一个极高版本号用于排序。"""
    parsed = _parse_semver(version)
    if parsed is not None:
        return parsed
    return (999, 999, 999, (), "")


def _compare_semver_tuples(a: tuple, b: tuple) -> int:
    """比较两个 semver 元组，返回 -1/0/1。"""
    for i in range(3):
        if a[i] < b[i]:
            return -1
        if a[i] > b[i]:
            return 1

    # major.minor.patch 相等，比较 pre-release
    a_pre = a[3]
    b_pre = b[3]

    # 无 pre-release > 有 pre-release
    if not a_pre and b_pre:
        return 1
    if a_pre and not b_pre:
        return -1
    if not a_pre and not b_pre:
        return 0

    # 都有 pre-release，逐项比较
    min_len = min(len(a_pre), len(b_pre))
    for i in range(min_len):
        a_type, a_val = a_pre[i]
        b_type, b_val = b_pre[i]

        if a_type == b_type:
            if a_val < b_val:
                return -1
            if a_val > b_val:
                return 1
        else:
            # 数字 < 字符串 (semver 规范)
            if a_type == "num" and b_type == "str":
                return -1
            return 1

    # 公共部分相等，更短的 pre-release 更小
    if len(a_pre) < len(b_pre):
        return -1
    if len(a_pre) > len(b_pre):
        return 1
    return 0


class VersionRangeExtractor:
    """漏洞版本范围提取器。

    使用正则从 CVE/漏洞描述文本中提取：
    - affected_ranges: 受影响版本区间列表
    - fixed_versions: 修复版本列表
    - introduced_in: 首次引入版本
    """

    def __init__(self):
        self.patterns = VERSION_PATTERNS + CN_PATTERNS
        self._cache: dict[str, dict[str, Any]] = {}

    def extract(self, description: str) -> dict[str, Any]:
        """从漏洞描述中提取版本区间信息。

        Args:
            description: CVE 描述文本

        Returns:
            {
                "affected_ranges": [{"start": "x", "end": "y"}, ...],
                "fixed_versions": ["x", ...],
                "introduced_in": "x" or None,
                "confidence": "high" | "medium" | "low",
                "raw_matches": [...]  # 所有正则匹配的原始结果
            }
        """
        if not description:
            return {
                "affected_ranges": [],
                "fixed_versions": [],
                "introduced_in": None,
                "confidence": "low",
                "raw_matches": [],
            }

        # 缓存查找（取前 200 字符作为 key）
        cache_key = description.strip()[:200]
        if cache_key in self._cache:
            logger.debug("VersionExtractor cache hit for key: %s", cache_key[:50])
            return self._cache[cache_key]

        raw_matches = []
        affected_ranges = []
        fixed_versions = []
        introduced_in = None

        for pattern, match_type in self.patterns:
            for match in re.finditer(pattern, description, re.IGNORECASE):
                groups = match.groups()
                raw_matches.append({
                    "text": match.group(0),
                    "type": match_type,
                    "groups": groups,
                })

                text_lower = match.group(0).lower()

                if match_type == "range":
                    affected_ranges.append({
                        "start": groups[0],
                        "end": groups[1],
                    })
                elif match_type == "before":
                    # "before X" 意味着版本 < X
                    affected_ranges.append({
                        "start": "0",
                        "end": groups[0],
                    })
                elif match_type == "range_end":
                    # "X and earlier" 意味着版本 <= X
                    affected_ranges.append({
                        "start": "0",
                        "end": groups[0],
                    })
                elif match_type == "fixed":
                    fixed_versions.append(groups[-1])
                elif match_type == "introduced":
                    introduced_in = groups[0]
                elif match_type == "affected":
                    # "affects X" 单独出现时不够精确，但不忽略
                    # 如果文本中只有 "affects X" 而没有区间信息，则作为单点
                    pass
                elif match_type in ("comparison_lt", "comparison_gt"):
                    self._handle_comparison(affected_ranges, match_type, groups, text_lower)
                elif match_type == "range_start":
                    # "from X" 意味着版本 >= X
                    affected_ranges.append({
                        "start": groups[0],
                        "end": "999.999.999",
                    })
                elif match_type == "version_only":
                    # 通用版本号，如果没有更精确的信息时作为 fallback
                    pass

        # 去重
        unique_fixed = list(dict.fromkeys(fixed_versions))

        # 合并重叠的版本区间
        merged_ranges = self._merge_ranges(affected_ranges)

        # 如果 affected_ranges 为空但从 affected/version_only 中得到了版本号，做最低限度的推断
        if not merged_ranges and raw_matches:
            version_only_versions = set()
            for m in raw_matches:
                if m["type"] == "affected" or m["type"] == "version_only":
                    ver = m["groups"][0]
                    # 只保留看起来像版本号的
                    if re.match(r'^\d+\.\d+', ver):
                        version_only_versions.add(ver)
            if version_only_versions:
                # 试用第一个版本号作为 affected 的单点区间
                # 但置信度设为 low
                pass  # 保留空区间，让上层判断

        # 判断置信度
        if merged_ranges or unique_fixed:
            confidence = "high" if (merged_ranges and unique_fixed) else "medium"
        else:
            confidence = "low"

        result = {
            "affected_ranges": merged_ranges,
            "fixed_versions": unique_fixed,
            "introduced_in": introduced_in,
            "confidence": confidence,
            "raw_matches": raw_matches,
        }

        # 写入缓存
        self._cache[cache_key] = result

        return result

    def _handle_comparison(
        self,
        affected_ranges: list[dict[str, str]],
        match_type: str,
        groups: tuple[str, ...],
        text_lower: str,
    ) -> None:
        """处理比较符号匹配，转换为版本区间。

        支持英文模式（2 个分组：操作符 + 版本号）
        和中文模式（1 个分组：仅版本号，操作符由 match_type 决定）。
        """
        if match_type == "comparison_lt":
            if len(groups) >= 2:
                # 英文模式: (<|<=) X
                op = groups[0].strip()
                ver = groups[1].strip()
                exclusive = (op == "<")
            else:
                # 中文模式: 低于/小于(等于) X
                ver = groups[0].strip()
                exclusive = "等于" not in text_lower
            if exclusive:
                affected_ranges.append({"start": "0", "end": ver, "exclusive_end": True})
            else:
                affected_ranges.append({"start": "0", "end": ver})
        elif match_type == "comparison_gt":
            if len(groups) >= 2:
                # 英文模式: (>|>=) X
                op = groups[0].strip()
                ver = groups[1].strip()
                exclusive = (op == ">")
            else:
                # 中文模式: 高于/大于(等于) X
                ver = groups[0].strip()
                exclusive = "等于" not in text_lower
            if exclusive:
                affected_ranges.append({"start": ver, "end": "999.999.999", "exclusive_start": True})
            else:
                affected_ranges.append({"start": ver, "end": "999.999.999"})

    def _merge_ranges(self, ranges: list[dict]) -> list[dict]:
        """合并重叠或连续的版本区间。

        Args:
            ranges: [{"start": "x", "end": "y", ...}, ...]

        Returns:
            合并后的区间列表
        """
        if not ranges:
            return []

        # 解析版本号为可比较元组
        parsed = []
        for r in ranges:
            start = _parse_semver_or_high(r.get("start", "0"))
            end = _parse_semver_or_high(r.get("end", "999.999.999"))
            parsed.append({
                "start_tuple": start,
                "end_tuple": end,
                "start": r.get("start", "0"),
                "end": r.get("end", "999.999.999"),
                "exclusive_start": r.get("exclusive_start", False),
                "exclusive_end": r.get("exclusive_end", False),
            })

        # 按 start 排序
        parsed.sort(key=lambda x: x["start_tuple"])

        # 合并
        merged = []
        current = parsed[0]
        for item in parsed[1:]:
            # 判断是否重叠或相邻：current.end >= item.start
            cmp = _compare_semver_tuples(current["end_tuple"], item["start_tuple"])
            if cmp >= 0:
                # 有重叠，扩展 end
                if _compare_semver_tuples(item["end_tuple"], current["end_tuple"]) > 0:
                    current["end_tuple"] = item["end_tuple"]
                    current["end"] = item["end"]
                    current["exclusive_end"] = item["exclusive_end"]
                # 如果 item.start 的边界更宽松，更新
                if item["exclusive_start"] and not current["exclusive_start"]:
                    # 保持更严格的边界（排他）
                    pass
            else:
                merged.append({
                    "start": current["start"],
                    "end": current["end"],
                })
                current = item

        merged.append({
            "start": current["start"],
            "end": current["end"],
        })

        return merged

    def is_version_affected(
        self,
        version: str,
        affected_ranges: list[dict[str, str]],
    ) -> bool:
        """判断版本是否在受影响的区间内。

        Args:
            version: 待检查的版本号
            affected_ranges: [{"start": "x", "end": "y"}, ...]

        Returns:
            是否受影响
        """
        if not affected_ranges:
            return False

        ver_tuple = _parse_semver(version)
        if ver_tuple is None:
            # 版本号格式异常，保守返回受影响
            return True

        for range_info in affected_ranges:
            start_str = range_info.get("start", "0")
            end_str = range_info.get("end", "999.999.999")

            start_tuple = _parse_semver_or_high(start_str)
            end_tuple = _parse_semver_or_high(end_str)

            exclusive_start = range_info.get("exclusive_start", False)
            exclusive_end = range_info.get("exclusive_end", False)

            # 比较下界
            cmp_start = _compare_semver_tuples(ver_tuple, start_tuple)
            if not exclusive_start:
                if cmp_start < 0:
                    continue
            else:
                if cmp_start <= 0:
                    continue

            # 比较上界
            cmp_end = _compare_semver_tuples(ver_tuple, end_tuple)
            if not exclusive_end:
                if cmp_end > 0:
                    continue
            else:
                if cmp_end >= 0:
                    continue

            return True

        return False

    def clear_cache(self) -> None:
        """清空缓存。"""
        self._cache.clear()
