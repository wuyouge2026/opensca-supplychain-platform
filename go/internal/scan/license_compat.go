package scan

import (
	"fmt"
	"strings"
)

// 本文件是 Python core/rules/license_compatibility.py 的 Go 移植（LICENSE_COMPAT_001，
// priority=48，位于 LicenseCheckRule 之前）。

// licenseCompatOrder 是矩阵键的插入顺序（Python dict 保序，normalize_spdx 的
// 字典遍历回落依赖该顺序，必须与 Python 完全一致）。
var licenseCompatOrder = []string{
	"gpl-3.0-only", "gpl-2.0-only", "agpl-3.0-only", "lgpl-2.1-only", "lgpl-3.0-only",
	"apache-2.0", "mit", "bsd-3-clause", "bsd-2-clause", "mpl-2.0", "epl-2.0", "sspl-1.0",
}

var licenseCompatMatrix = map[string]map[string]string{
	"gpl-3.0-only": {
		"gpl-3.0-only":  "compatible",
		"gpl-2.0-only":  "conditional",
		"gpl-2.0+":      "incompatible",
		"agpl-3.0-only": "compatible",
		"lgpl-3.0-only": "compatible",
		"lgpl-2.1-only": "one_way",
		"apache-2.0":    "incompatible",
		"mit":           "incompatible",
		"bsd-3-clause":  "incompatible",
		"bsd-2-clause":  "incompatible",
		"mpl-2.0":       "incompatible",
		"epl-2.0":       "incompatible",
		"sspl-1.0":      "incompatible",
	},
	"gpl-2.0-only": {
		"gpl-2.0-only":  "compatible",
		"gpl-3.0-only":  "incompatible",
		"agpl-3.0-only": "incompatible",
		"lgpl-2.1-only": "compatible",
		"lgpl-3.0-only": "compatible",
		"apache-2.0":    "incompatible",
		"mit":           "compatible",
		"bsd-3-clause":  "compatible",
		"bsd-2-clause":  "compatible",
		"mpl-2.0":       "incompatible",
	},
	"agpl-3.0-only": {
		"agpl-3.0-only": "compatible",
		"gpl-3.0-only":  "compatible",
		"gpl-2.0-only":  "incompatible",
		"apache-2.0":    "incompatible",
		"mit":           "incompatible",
		"sspl-1.0":      "incompatible",
	},
	"lgpl-2.1-only": {
		"lgpl-2.1-only": "compatible",
		"lgpl-3.0-only": "compatible",
		"gpl-2.0-only":  "compatible",
		"gpl-3.0-only":  "one_way",
		"mit":           "compatible",
		"apache-2.0":    "incompatible",
		"bsd-3-clause":  "compatible",
		"bsd-2-clause":  "compatible",
	},
	"lgpl-3.0-only": {
		"lgpl-3.0-only": "compatible",
		"lgpl-2.1-only": "compatible",
		"gpl-2.0-only":  "compatible",
		"gpl-3.0-only":  "compatible",
		"mit":           "compatible",
		"apache-2.0":    "incompatible",
		"bsd-3-clause":  "compatible",
	},
	"apache-2.0": {
		"apache-2.0":    "compatible",
		"mit":           "compatible",
		"bsd-3-clause":  "compatible",
		"bsd-2-clause":  "compatible",
		"gpl-3.0-only":  "incompatible",
		"gpl-2.0-only":  "incompatible",
		"agpl-3.0-only": "incompatible",
		"lgpl-2.1-only": "one_way",
		"lgpl-3.0-only": "one_way",
		"mpl-2.0":       "compatible",
		"epl-2.0":       "incompatible",
		"sspl-1.0":      "incompatible",
	},
	"mit": {
		"mit":           "compatible",
		"apache-2.0":    "compatible",
		"bsd-3-clause":  "compatible",
		"bsd-2-clause":  "compatible",
		"isc":           "compatible",
		"unlicense":     "compatible",
		"gpl-2.0-only":  "compatible",
		"gpl-3.0-only":  "compatible",
		"agpl-3.0-only": "compatible",
		"lgpl-2.1-only": "compatible",
		"lgpl-3.0-only": "compatible",
		"mpl-2.0":       "compatible",
		"epl-2.0":       "incompatible",
		"sspl-1.0":      "incompatible",
	},
	"bsd-3-clause": {
		"bsd-3-clause":  "compatible",
		"bsd-2-clause":  "compatible",
		"mit":           "compatible",
		"apache-2.0":    "compatible",
		"isc":           "compatible",
		"gpl-2.0-only":  "compatible",
		"gpl-3.0-only":  "compatible",
		"lgpl-2.1-only": "compatible",
	},
	"bsd-2-clause": {
		"bsd-2-clause": "compatible",
		"bsd-3-clause": "compatible",
		"mit":          "compatible",
		"isc":          "compatible",
		"gpl-2.0-only": "compatible",
		"gpl-3.0-only": "compatible",
	},
	"mpl-2.0": {
		"mpl-2.0":      "compatible",
		"gpl-2.0-only": "incompatible",
		"gpl-3.0-only": "compatible",
		"apache-2.0":   "compatible",
		"mit":          "compatible",
		"bsd-3-clause": "compatible",
	},
	"epl-2.0": {
		"epl-2.0":      "compatible",
		"gpl-3.0-only": "incompatible",
		"apache-2.0":   "incompatible",
		"mit":          "incompatible",
	},
	"sspl-1.0": {
		"sspl-1.0":      "compatible",
		"gpl-2.0-only":  "incompatible",
		"gpl-3.0-only":  "incompatible",
		"agpl-3.0-only": "incompatible",
		"apache-2.0":    "incompatible",
		"mit":           "incompatible",
		"bsd-3-clause":  "incompatible",
	},
}

// pyRstrip 模拟 Python str.rstrip(cutset)。
func pyRstrip(s, cutset string) string {
	return strings.TrimRight(s, cutset)
}

// NormalizeSPDXForCompat 对齐 _normalize_spdx。
func NormalizeSPDXForCompat(spdxID string) string {
	lower := strings.ToLower(strings.TrimSpace(spdxID))
	if strings.HasPrefix(lower, "gpl-2") && strings.Contains(lower, "+") {
		return "gpl-2.0+"
	}
	if strings.HasPrefix(lower, "gpl-3") && strings.Contains(lower, "+") {
		return "gpl-3.0+"
	}
	if _, ok := licenseCompatMatrix[lower]; ok {
		return lower
	}
	firstSegment := strings.SplitN(lower, "-", 2)[0]
	for _, key := range licenseCompatOrder {
		if strings.HasPrefix(lower, pyRstrip(key, "-only")) || strings.HasPrefix(key, firstSegment) {
			return key
		}
	}
	return lower
}

// CheckLicenseCompatibility 检查两个归一化 SPDX 的兼容性（对齐 _check_compatibility）。
func CheckLicenseCompatibility(spdxA, spdxB string) string {
	if spdxA == spdxB {
		return "compatible"
	}
	if row, ok := licenseCompatMatrix[spdxA]; ok {
		if result := row[spdxB]; result != "" {
			return result
		}
	}
	if row, ok := licenseCompatMatrix[spdxB]; ok {
		if result := row[spdxA]; result != "" {
			if result == "one_way" {
				return "compatible"
			}
			return result
		}
	}
	return "incompatible"
}

// AnalyzeLicenseCompatibility 对齐 LicenseCompatibilityRule.analyze。
func AnalyzeLicenseCompatibility(comp Component, allComponents []Component) []Finding {
	findings := []Finding{}
	currentSPDX := comp.LicenseSpdxID
	if currentSPDX == "" || len(allComponents) == 0 {
		return findings
	}
	currentNorm := NormalizeSPDXForCompat(currentSPDX)
	checkedPairs := map[string]bool{}
	type seenEntry struct {
		index int
	}
	seen := map[string]seenEntry{}
	order := []string{}
	severityOrder := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	addFinding := func(f Finding) {
		conflict := getStr(f.ExtraData, "conflict_with", "")
		key := f.ComponentName + "\x00" + conflict
		existingIdx, exists := seen[key]
		if !exists {
			seen[key] = seenEntry{index: len(findings)}
			order = append(order, key)
			findings = append(findings, f)
			return
		}
		existing := findings[existingIdx.index]
		newRank, okNew := severityOrder[f.Severity]
		if !okNew {
			newRank = 99
		}
		oldRank, okOld := severityOrder[existing.Severity]
		if !okOld {
			oldRank = 99
		}
		if newRank < oldRank {
			findings[existingIdx.index] = f
		}
	}
	_ = order
	for _, other := range allComponents {
		otherSPDX := other.LicenseSpdxID
		if otherSPDX == "" || other.Name == comp.Name {
			continue
		}
		otherNorm := NormalizeSPDXForCompat(otherSPDX)
		pair := currentNorm + "\x00" + otherNorm
		reverse := otherNorm + "\x00" + currentNorm
		if checkedPairs[pair] || checkedPairs[reverse] {
			continue
		}
		checkedPairs[pair] = true
		result := CheckLicenseCompatibility(currentNorm, otherNorm)
		makeFinding := func(severity, desc, rec, compatType string) Finding {
			f := NewFinding()
			f.RuleID = "LICENSE_COMPAT_001"
			f.RuleName = "多许可证兼容性检测"
			f.Category = "license"
			f.Severity = severity
			f.Description = desc
			f.Recommendation = rec
			f.ComponentName = comp.Name
			f.ComponentVersion = comp.Version
			f.ExtraData = map[string]any{
				"check_type":       "license_compatibility",
				"conflict_with":    other.Name,
				"conflict_license": otherSPDX,
				"compat_type":      compatType,
			}
			return f
		}
		switch result {
		case "incompatible":
			desc := fmt.Sprintf("许可证不兼容：组件 %s (%s) 与组件 %s (%s) 的许可证不兼容", comp.Name, currentSPDX, other.Name, otherSPDX)
			rec := fmt.Sprintf("建议替换 %s 或 %s 的许可证兼容版本。使用同一许可证族（如 MIT/MIT）或兼容的宽松许可证可解决冲突。", comp.Name, other.Name)
			addFinding(makeFinding("high", desc, rec, "incompatible"))
		case "conditional":
			desc := fmt.Sprintf("许可证条件兼容：组件 %s (%s) 与组件 %s (%s) 的许可证需满足特定条件才能兼容", comp.Name, currentSPDX, other.Name, otherSPDX)
			rec := fmt.Sprintf("检查 %s 和 %s 的具体条款。通常需要以 %s 的条款分发组合代码。", currentSPDX, otherSPDX, currentSPDX)
			addFinding(makeFinding("medium", desc, rec, "conditional"))
		case "one_way":
			desc := fmt.Sprintf("单向兼容：组件 %s (%s) 可以兼容组件 %s (%s) 的许可证，但反向不成立", comp.Name, currentSPDX, other.Name, otherSPDX)
			rec := fmt.Sprintf("如果项目整体以 %s 分发，需评估 %s 组件的引入影响。", otherSPDX, currentSPDX)
			addFinding(makeFinding("info", desc, rec, "one_way"))
		}
	}
	return findings
}
