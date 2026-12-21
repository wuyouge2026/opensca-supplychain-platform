package scan

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// 本文件是 Python opensca_scanner/core/version_range.py 的逐语义 Go 移植：
// 国内漏洞库（CNVulnRule）与升级建议都用它做版本区间匹配，口径必须一致。

var (
	rePrereleaseSuffix = regexp.MustCompile(`^([a-zA-Z]*)(\d*)$`)
	reVersionPart      = regexp.MustCompile(`^(\d+)(.*)$`)
	reIntervalShape    = regexp.MustCompile(`^[\[\]\(\)].+[\[\]\(\)]$`)
	reLeadingDigits    = regexp.MustCompile(`^(\d+)`)
)

func parsePrereleaseSuffix(part string) (string, int) {
	m := rePrereleaseSuffix.FindStringSubmatch(part)
	if m == nil {
		return part, 0
	}
	num := 0
	if m[2] != "" {
		// Python int() 对超长数字不失败；这里忽略错误并按 0 处理（版本段数字）。
		if v, err := strconv.Atoi(m[2]); err == nil {
			num = v
		}
	}
	return m[1], num
}

func parseVersionPart(part string) (int, string) {
	m := reVersionPart.FindStringSubmatch(part)
	if m == nil {
		return 0, part
	}
	num := 0
	if v, err := strconv.Atoi(m[1]); err == nil {
		num = v
	}
	return num, strings.TrimLeft(m[2], "-")
}

// CompareVersions 比较两个版本号：v1<v2 返回 -1，相等 0，v1>v2 返回 1。
// 与 Python compare_versions 相同：空串报错；任一为 "*" 视为相等（通配语义）。
func CompareVersions(v1, v2 string) (int, error) {
	if v1 == "" || v2 == "" {
		return 0, fmt.Errorf("版本号不能为空")
	}
	if v1 == v2 {
		return 0, nil
	}
	if v1 == "*" || v2 == "*" {
		return 0, nil
	}
	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")
	maxLen := len(parts1)
	if len(parts2) > maxLen {
		maxLen = len(parts2)
	}
	for i := 0; i < maxLen; i++ {
		p1 := "0"
		if i < len(parts1) {
			p1 = parts1[i]
		}
		p2 := "0"
		if i < len(parts2) {
			p2 = parts2[i]
		}
		num1, pre1 := parseVersionPart(p1)
		num2, pre2 := parseVersionPart(p2)
		if num1 != num2 {
			if num1 < num2 {
				return -1, nil
			}
			return 1, nil
		}
		if pre1 != "" && pre2 == "" {
			return -1, nil
		}
		if pre1 == "" && pre2 != "" {
			return 1, nil
		}
		if pre1 != "" && pre2 != "" && pre1 != pre2 {
			prefix1, suffix1 := parsePrereleaseSuffix(pre1)
			prefix2, suffix2 := parsePrereleaseSuffix(pre2)
			if prefix1 != prefix2 {
				if prefix1 < prefix2 {
					return -1, nil
				}
				return 1, nil
			}
			if suffix1 != suffix2 {
				if suffix1 < suffix2 {
					return -1, nil
				}
				return 1, nil
			}
			if pre1 < pre2 {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

func getBaseVersion(version string) string {
	parts := strings.Split(version, ".")
	base := make([]string, 0, len(parts))
	for _, part := range parts {
		if m := reLeadingDigits.FindStringSubmatch(part); m != nil {
			base = append(base, m[1])
		} else {
			base = append(base, part)
		}
	}
	return strings.Join(base, ".")
}

// VersionInterval 是单个版本区间 [low, high]。
type VersionInterval struct {
	Low           string
	High          string
	LowInclusive  bool
	HighInclusive bool
}

// Contains 判断版本是否落在区间内（对齐 Python VersionInterval.contains）。
func (iv VersionInterval) Contains(version string) bool {
	if iv.Low != "*" {
		cmpLow, err := CompareVersions(iv.Low, version)
		if err != nil {
			return false
		}
		if iv.LowInclusive {
			if cmpLow > 0 {
				base := getBaseVersion(version)
				if base != version {
					cmpBase, err := CompareVersions(iv.Low, base)
					if err != nil || cmpBase > 0 {
						return false
					}
				} else {
					return false
				}
			}
		} else if cmpLow >= 0 {
			return false
		}
	}
	if iv.High == "*" {
		return true
	}
	cmpHigh, err := CompareVersions(iv.High, version)
	if err != nil {
		return false
	}
	if iv.HighInclusive {
		if cmpHigh < 0 {
			return false
		}
	} else if cmpHigh <= 0 {
		return false
	}
	return true
}

// VersionRange 是并集版本范围。
type VersionRange struct {
	Intervals []VersionInterval
}

// ParseVersionRange 解析 OpenSCA 风格版本范围（[a,b)||[c,d)、[1.0]、*）。
func ParseVersionRange(spec string) (VersionRange, error) {
	if strings.TrimSpace(spec) == "" {
		return VersionRange{}, fmt.Errorf("版本范围表达式不能为空")
	}
	spec = strings.TrimSpace(spec)
	if spec == "*" {
		return VersionRange{Intervals: []VersionInterval{{Low: "*", High: "*", LowInclusive: true, HighInclusive: true}}}, nil
	}
	parts := strings.Split(spec, "||")
	intervals := make([]VersionInterval, 0, len(parts))
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			return VersionRange{}, fmt.Errorf("版本范围段为空: %s", spec)
		}
		iv, err := parseVersionInterval(part)
		if err != nil {
			return VersionRange{}, err
		}
		intervals = append(intervals, iv)
	}
	if len(intervals) == 0 {
		return VersionRange{}, fmt.Errorf("无法解析版本范围: %s", spec)
	}
	return VersionRange{Intervals: intervals}, nil
}

func parseVersionInterval(spec string) (VersionInterval, error) {
	if !reIntervalShape.MatchString(spec) {
		return VersionInterval{}, fmt.Errorf("非法版本区间格式: %s", spec)
	}
	lowInclusive := spec[0] == '['
	highInclusive := spec[len(spec)-1] == ']'
	inner := spec[1 : len(spec)-1]
	if !strings.Contains(inner, ",") {
		version := strings.TrimSpace(inner)
		if version == "" {
			return VersionInterval{}, fmt.Errorf("版本号为空: %s", spec)
		}
		return VersionInterval{Low: version, High: version, LowInclusive: true, HighInclusive: true}, nil
	}
	idx := strings.Index(inner, ",")
	low := strings.TrimSpace(inner[:idx])
	high := strings.TrimSpace(inner[idx+1:])
	if low == "" && high == "" {
		return VersionInterval{}, fmt.Errorf("版本区间两端都为空: %s", spec)
	}
	if low == "" {
		low = "0"
	}
	if high == "" {
		high = "*"
	}
	return VersionInterval{Low: low, High: high, LowInclusive: lowInclusive, HighInclusive: highInclusive}, nil
}

// Contains 判断版本是否落在并集范围内。
func (vr VersionRange) Contains(version string) bool {
	v := strings.TrimSpace(version)
	if v == "" {
		return false
	}
	for _, iv := range vr.Intervals {
		if iv.Contains(v) {
			return true
		}
	}
	return false
}
