package scan

import (
	"regexp"
	"strings"
)

// 本文件是 Python core/fix_advisor.py 的 Go 移植（G-05 精确版本升级建议）。

var (
	reVersionPartPure = regexp.MustCompile(`^(\d+)(.*)$`)
	reLeadingNum      = regexp.MustCompile(`^(\d+)`)
	reBareComparator  = regexp.MustCompile(`^(<=|>=|<|>)\s*(.+)$`)
)

// BumpPatch 把版本号最后一个纯数字段 +1（2.14.1 → 2.14.2；2.0 → 2.1）。
// 返回空串表示无法安全递增（对齐 Python 返回 None）。
func BumpPatch(version string) string {
	parts := strings.Split(version, ".")
	for i := len(parts) - 1; i >= 0; i-- {
		m := reVersionPartPure.FindStringSubmatch(parts[i])
		if m != nil && m[2] == "" {
			// Python int() 无上限；使用十进制字符串自增避免 int 溢出差异。
			parts[i] = incrementDecimal(m[1])
			return strings.Join(parts, ".")
		}
	}
	return ""
}

func incrementDecimal(digits string) string {
	b := []byte(digits)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < '9' {
			b[i]++
			return string(b)
		}
		b[i] = '0'
	}
	return "1" + string(b)
}

// SameMajor 判断两个版本是否同主版本（首段数字相同）。
func SameMajor(current, suggested string) bool {
	a := reLeadingNum.FindStringSubmatch(current)
	b := reLeadingNum.FindStringSubmatch(suggested)
	return a != nil && b != nil && a[1] == b[1]
}

// SuggestUpgrade 按受影响区间给出最小安全升级建议（对齐 suggest_upgrade）。
func SuggestUpgrade(affectedRange, currentVersion string) map[string]any {
	result := map[string]any{
		"strategy":          "manual",
		"current_version":   currentVersion,
		"suggested_version": "",
		"same_major":        false,
		"reason":            "",
	}
	vr, err := ParseVersionRange(affectedRange)
	if err != nil {
		result["reason"] = "受影响区间无法解析（" + err.Error() + "），请人工确认升级目标"
		return result
	}
	if !vr.Contains(currentVersion) {
		result["strategy"] = "none"
		result["reason"] = "当前版本 " + currentVersion + " 不在受影响区间 " + affectedRange + " 内，无需升级"
		return result
	}
	containing := []VersionInterval{}
	for _, iv := range vr.Intervals {
		if iv.Contains(currentVersion) {
			containing = append(containing, iv)
		}
	}
	for _, iv := range containing {
		if iv.High == "*" {
			result["reason"] = "受影响区间上界无界，无法从区间推断安全版本；建议升级到官方最新稳定版"
			return result
		}
	}
	maxIV := containing[0]
	for _, iv := range containing[1:] {
		if cmp, err := CompareVersions(iv.High, maxIV.High); err == nil && cmp > 0 {
			maxIV = iv
		}
	}
	ceiling := maxIV.High
	candidate := ""
	if !maxIV.HighInclusive {
		candidate = ceiling
	} else {
		pureParts := 0
		for _, p := range strings.Split(ceiling, ".") {
			if m := reVersionPartPure.FindStringSubmatch(p); m != nil && m[2] == "" {
				pureParts++
			}
		}
		if pureParts < 3 {
			candidate = ceiling + ".1"
		} else {
			candidate = BumpPatch(ceiling)
		}
	}
	if candidate == "" {
		result["reason"] = "上界版本 " + ceiling + " 无法推导后续版本，请人工确认升级目标"
		return result
	}
	steps := 0
	for vr.Contains(candidate) && steps < 200 {
		steps++
		candidate = BumpPatch(candidate)
		if candidate == "" {
			break
		}
	}
	if candidate != "" && !vr.Contains(candidate) {
		result["strategy"] = "minimal-bump"
		result["suggested_version"] = candidate
		sameMajor := SameMajor(currentVersion, candidate)
		result["same_major"] = sameMajor
		scope := "跨主版本"
		if sameMajor {
			scope = "同主版本"
		}
		result["reason"] = "受影响区间 " + affectedRange + "；" + candidate + " 为首个不受影响的版本（最小升级，" + scope + "）"
		return result
	}
	result["reason"] = "未能从受影响区间推导出安全版本，请参考官方通告人工确认"
	return result
}

// FixVulnRef 是升级建议输入的一条漏洞区间引用。
type FixVulnRef struct {
	AffectedVersion string
	CveID           string
}

// SuggestForComponent 为组件的多个漏洞取最严格的升级建议（对齐 suggest_for_component）。
func SuggestForComponent(componentName, currentVersion string, vulns []FixVulnRef) map[string]any {
	ranges := []string{}
	for _, v := range vulns {
		if r := strings.TrimSpace(v.AffectedVersion); r != "" {
			ranges = append(ranges, r)
		}
	}
	if len(ranges) == 0 {
		return map[string]any{
			"strategy":          "manual",
			"current_version":   currentVersion,
			"suggested_version": "",
			"same_major":        false,
			"reason":            "漏洞缺少受影响版本区间，请参考漏洞通告人工确认",
		}
	}
	normalized := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if m := reBareComparator.FindStringSubmatch(r); m != nil {
			op := m[1]
			ver := strings.TrimSpace(m[2])
			switch op {
			case "<":
				normalized = append(normalized, "(*,"+ver+")")
			case "<=":
				normalized = append(normalized, "(*,"+ver+"]")
			case ">":
				normalized = append(normalized, "("+ver+",*)")
			default:
				normalized = append(normalized, "["+ver+",*)")
			}
		} else if r == "*" {
			normalized = append(normalized, "*")
		} else if strings.HasPrefix(r, "[") || strings.HasPrefix(r, "(") || strings.HasPrefix(r, "*") {
			normalized = append(normalized, r)
		} else {
			normalized = append(normalized, "["+r+"]")
		}
	}
	union := strings.Join(normalized, "||")
	out := SuggestUpgrade(union, currentVersion)
	cves := []string{}
	for _, v := range vulns {
		cve := v.CveID
		if cve != "" {
			cves = append(cves, cve)
		}
	}
	if len(cves) > 0 {
		limited := cves
		if len(limited) > 10 {
			limited = limited[:10]
		}
		out["cves"] = limited
		firstFive := cves
		if len(firstFive) > 5 {
			firstFive = firstFive[:5]
		}
		out["reason"] = "组件 " + componentName + " " + currentVersion + "：" + getStr(out, "reason", "") + "（涉及 " + strings.Join(firstFive, ", ") + "）"
	}
	return out
}
