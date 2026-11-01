"""版本范围解析器。

实现 OpenSCA 风格版本范围语法的解析和匹配，支持：
- 区间语法：[a,b] (a,b) [a,b) (a,b]
- 精确匹配：[1.0]
- 并集语法：[a,b)||[c,d)
- 通配符：*
- 预发布版本比较
"""

import re
from dataclasses import dataclass


def _parse_prerelease_suffix(part: str) -> tuple[int, str]:
    """解析预发布后缀中的前缀和数字部分。

    例如 "beta9" → ("beta", 9), "rc1" → ("rc", 1), "SNAPSHOT" → ("SNAPSHOT", 0)

    Args:
        part: 预发布后缀字符串

    Returns:
        (字符串前缀, 数字后缀) 的元组
    """
    match = re.match(r"^([a-zA-Z]*)(\d*)$", part)
    if not match:
        return (part, 0)
    prefix = match.group(1)
    num_str = match.group(2)
    num = int(num_str) if num_str else 0
    return (prefix, num)


def _parse_version_part(part: str) -> tuple[int, str]:
    """解析单个版本号段，返回 (数字部分, 预发布后缀)。

    Args:
        part: 版本号段，如 "2" 或 "0-beta9"

    Returns:
        (数字值, 预发布后缀) 的元组
    """
    match = re.match(r"^(\d+)(.*)$", part)
    if not match:
        return (0, part)
    return (int(match.group(1)), match.group(2).lstrip("-"))


def compare_versions(v1: str, v2: str) -> int:
    """比较两个版本号的大小。

    支持多段版本号（如 1.2.3.4），缺失段补 0。
    正确处理预发布版本（如 2.0.0-beta < 2.0.0）。

    Args:
        v1: 第一个版本号
        v2: 第二个版本号

    Returns:
        -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2

    Raises:
        ValueError: 当版本号格式非法时
    """
    if not v1 or not v2:
        raise ValueError("版本号不能为空")

    if v1 == v2:
        return 0

    # 处理通配符
    if v1 == "*" or v2 == "*":
        return 0

    parts1 = v1.split(".")
    parts2 = v2.split(".")

    max_len = max(len(parts1), len(parts2))

    for i in range(max_len):
        p1 = parts1[i] if i < len(parts1) else "0"
        p2 = parts2[i] if i < len(parts2) else "0"

        num1, pre1 = _parse_version_part(p1)
        num2, pre2 = _parse_version_part(p2)

        if num1 != num2:
            return -1 if num1 < num2 else 1

        # 数字部分相同，比较预发布后缀
        # 有预发布后缀 < 无预发布后缀（2.0.0-beta < 2.0.0）
        if pre1 and not pre2:
            return -1
        if not pre1 and pre2:
            return 1
        if pre1 and pre2 and pre1 != pre2:
            # 使用带数字感知的比较
            # beta9 < beta10
            prefix1, num_suffix1 = _parse_prerelease_suffix(pre1)
            prefix2, num_suffix2 = _parse_prerelease_suffix(pre2)
            if prefix1 != prefix2:
                return -1 if prefix1 < prefix2 else 1
            if num_suffix1 != num_suffix2:
                return -1 if num_suffix1 < num_suffix2 else 1
            return -1 if pre1 < pre2 else 1

    return 0


def _get_base_version(version: str) -> str:
    """获取版本号的基础版本（移除预发布后缀）。

    例如 "2.0.0-beta" → "2.0.0"

    Args:
        version: 版本号

    Returns:
        不含预发布后缀的基础版本
    """
    parts = version.split(".")
    base_parts = []
    for part in parts:
        match = re.match(r"^(\d+)", part)
        if match:
            base_parts.append(match.group(1))
        else:
            base_parts.append(part)
    return ".".join(base_parts)


@dataclass
class VersionInterval:
    """版本区间。"""

    low: str
    high: str
    low_inclusive: bool
    high_inclusive: bool

    def contains(self, version: str) -> bool:
        """判断版本是否在此区间内。

        Args:
            version: 要检查的版本号

        Returns:
            是否在区间内
        """
        # 注意：low=="*" 只表示无下界约束，绝不能短路返回 True——
        # 否则 [*,2.3.2) 会匹配全部版本（含 2.3.2 及以上），漏洞匹配全错（G-05 实测回归）。
        # 同时 low=="*" 时也不能走 compare_versions——它对 "*" 返回 0（通配语义），
        # 与 exclusive 下界组合会拒绝一切版本（(*,x) 全空，R-02 实测回归）。
        # 正确语义：无下界 → 跳过下界检查，只判上界。
        # 检查下界（仅非通配时）
        if self.low != "*":
            # 对于预发布版本（如 2.0.0-beta），如果其基础版本（2.0.0）>= 下界，
            # 则视为在范围内（预发布版本是 release 之前的迭代）
            cmp_low = compare_versions(self.low, version)
            if self.low_inclusive:
                if cmp_low > 0:
                    # 检查是否是预发布版本在范围内
                    base_version = _get_base_version(version)
                    if base_version != version:
                        cmp_base = compare_versions(self.low, base_version)
                        if cmp_base <= 0:
                            pass  # 预发布版本的基础版本在范围内
                        else:
                            return False
                    else:
                        return False
            else:
                if cmp_low >= 0:
                    return False

        # 检查上界
        if self.high == "*":
            return True

        cmp_high = compare_versions(self.high, version)
        if self.high_inclusive:
            if cmp_high < 0:
                return False
        else:
            if cmp_high <= 0:
                return False

        return True


class VersionRange:
    """版本范围解析器。

    支持 OpenSCA 风格版本范围语法：
    - [1.0,2.0]  闭区间
    - (1.0,2.0)  开区间
    - [1.0,2.0)  左闭右开
    - (1.0,2.0]  左开右闭
    - [1.0]       精确匹配
    - [1.0,2.0)||[3.0,4.0)  并集
    - *           通配符（匹配任意版本）
    """

    def __init__(self, intervals: list[VersionInterval]):
        self.intervals = intervals

    @classmethod
    def parse(cls, spec: str) -> "VersionRange":
        """解析版本范围表达式。

        Args:
            spec: 版本范围表达式字符串

        Returns:
            VersionRange 实例

        Raises:
            ValueError: 当格式非法时
        """
        if not spec or not spec.strip():
            raise ValueError("版本范围表达式不能为空")

        spec = spec.strip()

        # 通配符
        if spec == "*":
            return cls([
                VersionInterval("*", "*", True, True)
            ])

        # 按 || 分割并集
        parts = re.split(r"\|\|", spec)
        intervals: list[VersionInterval] = []

        for part in parts:
            part = part.strip()
            if not part:
                raise ValueError(f"版本范围段为空: {spec}")

            interval = cls._parse_interval(part)
            intervals.append(interval)

        if not intervals:
            raise ValueError(f"无法解析版本范围: {spec}")

        return cls(intervals)

    @classmethod
    def _parse_interval(cls, spec: str) -> VersionInterval:
        """解析单个区间表达式。

        Args:
            spec: 单个区间表达式，如 "[1.0,2.0]"

        Returns:
            VersionInterval 实例

        Raises:
            ValueError: 当格式非法时
        """
        if not re.match(r'^[\[\]\(\)].+[\[\]\(\)]$', spec):
            raise ValueError(f"非法版本区间格式: {spec}")

        low_inclusive = spec[0] == "["
        high_inclusive = spec[-1] == "]"

        inner = spec[1:-1]

        # 精确匹配：[1.0]
        if "," not in inner:
            version = inner.strip()
            if not version:
                raise ValueError(f"版本号为空: {spec}")
            return VersionInterval(version, version, True, True)

        # 区间：[a,b]
        parts = inner.split(",", 1)
        low = parts[0].strip()
        high = parts[1].strip()

        if not low and not high:
            raise ValueError(f"版本区间两端都为空: {spec}")
        if not low:
            low = "0"
        if not high:
            high = "*"

        return VersionInterval(low, high, low_inclusive, high_inclusive)

    def contains(self, version: str) -> bool:
        """判断版本号是否在此范围中。

        Args:
            version: 要检查的版本号

        Returns:
            是否在范围内
        """
        if not version or not version.strip():
            return False

        return any(interval.contains(version.strip()) for interval in self.intervals)
