package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ParseOpenSCARaw 把 opensca-cli 原始 JSON 解析为 OpenSCAResult
// （对齐 cli/parser.py 的 _parse_components / _parse_vulnerabilities）。
func ParseOpenSCARaw(raw map[string]any) OpenSCAResult {
	result := OpenSCAResult{RawJSON: raw, Components: []Component{}, Vulnerabilities: []Vulnerability{}}
	if raw == nil {
		return result
	}
	if info, ok := raw["info"].(map[string]any); ok {
		result.ToolName = getStr(info, "tool", "")
		result.ToolVersion = getStr(info, "version", "")
	}
	depends, _ := raw["depends"].([]any)
	if len(depends) == 0 {
		return result
	}
	seenComp := map[string]bool{}
	// 同一漏洞 ID 可能命中多个组件（尤其同 CVE 多包），去重键必须带上组件身份，
	// 不能按 vuln_id 全局去重，否则后续组件的漏洞会被静默丢弃。
	seenVuln := map[string]bool{}
	for _, depRaw := range depends {
		entry, ok := depRaw.(map[string]any)
		if !ok {
			continue
		}
		name := getStr(entry, "name", "")
		vendor := getStr(entry, "vendor", "")
		version := getStr(entry, "version", "")
		language := getStr(entry, "language", "")
		purl := getStr(entry, "purl", "")
		if purl != "" {
			purl = NormalizePURL(purl)
		} else {
			purl = GeneratePURL(Component{Name: name, Version: version, Vendor: vendor, Language: language})
		}
		if full := FullNameFromPURL(purl); full != "" {
			name = full
		}
		key := name + "\x00" + version + "\x00" + vendor
		if !seenComp[key] {
			seenComp[key] = true
			licenseName := ""
			licenseSpdx := ""
			if licenses, ok := entry["licenses"].([]any); ok && len(licenses) > 0 {
				switch first := licenses[0].(type) {
				case map[string]any:
					licenseName = getStr(first, "name", "")
					licenseSpdx = getStr(first, "spdx_id", "")
					if licenseSpdx == "" && licenseName != "" && isASCIIUpperStart(licenseName) {
						licenseSpdx = licenseName
					}
				case string:
					licenseName = first
					licenseSpdx = first
				}
			}
			paths := []string{}
			switch p := entry["path"].(type) {
			case string:
				paths = append(paths, p)
			case []any:
				for _, item := range p {
					if item != nil {
						paths = append(paths, pyString(item))
					}
				}
			}
			result.Components = append(result.Components, Component{
				Name: name, Vendor: vendor, Version: version, Language: language,
				Paths: paths, LicenseName: licenseName, LicenseSpdxID: licenseSpdx, Purl: purl,
			})
		}
		// vulnerabilities（按 vuln_id 全局去重，与 Python 一致）
			vulnList, _ := entry["vulnerabilities"].([]any)
			for _, vRaw := range vulnList {
				vEntry, ok := vRaw.(map[string]any)
				if !ok {
					continue
				}
				vulnID := getStr(vEntry, "id", "")
				vulnKey := vulnID + "\x00" + name + "\x00" + version
				if vulnID == "" || seenVuln[vulnKey] {
					continue
				}
				seenVuln[vulnKey] = true
			result.Vulnerabilities = append(result.Vulnerabilities, Vulnerability{
				ID:              vulnID,
				CveID:           getStr(vEntry, "cve_id", ""),
				CnnvdID:         getStr(vEntry, "cnnvd_id", ""),
				CnvdID:          getStr(vEntry, "cnvd_id", ""),
				Name:            getStr(vEntry, "name", ""),
				Description:     getStr(vEntry, "description", ""),
				Suggestion:      getStr(vEntry, "suggestion", ""),
				AttackType:      getStr(vEntry, "attack_type", ""),
				ReleaseDate:     getStr(vEntry, "release_date", ""),
				SecurityLevelID: getInt(vEntry, "security_level_id", 0),
				ExploitLevelID:  getInt(vEntry, "exploit_level_id", 0),
				Source:          getStr(vEntry, "source", "opensca"),
				// name 已由 PURL 规范化（scoped npm 等）；必须与 Component.Name 同口径，
				// 否则后续 componentVulns 关联 Map 会查不到漏洞。
				ComponentName:   name,
				AffectedVersion: getStr(vEntry, "version", ""),
			})
		}
	}
	return result
}

// FindingsFromOpenSCAVulnerabilities 把 OpenSCA CLI 解析出的漏洞转换为标准 Finding。
// 这是 OpenSCA 主引擎进入报告、评分、风险中心入库的唯一转换入口。
func FindingsFromOpenSCAVulnerabilities(vulns []Vulnerability) []Finding {
	findings := make([]Finding, 0, len(vulns))
	for _, v := range vulns {
		if strings.TrimSpace(v.ComponentName) == "" {
			continue
		}
		ruleID := strings.TrimSpace(v.CveID)
		if ruleID == "" {
			ruleID = strings.TrimSpace(v.ID)
		}
		if ruleID == "" {
			ruleID = "OPENSCA_UNKNOWN"
		}
		severity := cnVulnSeverityMap[v.SecurityLevelID]
		if severity == "" {
			severity = "info"
		}
		name := strings.TrimSpace(v.Name)
		if name == "" {
			name = ruleID
		}
		description := strings.TrimSpace(v.Description)
		if description == "" {
			description = "OpenSCA 检出漏洞: " + name
		}
		f := NewFinding()
		f.RuleID = ruleID
		f.RuleName = "OpenSCA: " + name
		f.Category = "vulnerability"
		f.Severity = NormalizeSeverity(severity)
		f.Description = fmt.Sprintf("[OpenSCA] %s - %s@%s", description, v.ComponentName, v.AffectedVersion)
		f.Recommendation = strings.TrimSpace(v.Suggestion)
		if f.Recommendation == "" {
			f.Recommendation = "请升级受影响组件或采取缓解措施"
		}
		f.ComponentName = v.ComponentName
		f.ComponentVersion = v.AffectedVersion
		f.ExtraData = map[string]any{
			"source":            "opensca",
			"vuln_id":           v.ID,
			"cve_id":            v.CveID,
			"cnnvd_id":          v.CnnvdID,
			"cnvd_id":           v.CnvdID,
			"attack_type":       v.AttackType,
			"release_date":      v.ReleaseDate,
			"security_level_id": v.SecurityLevelID,
			"exploit_level_id":  v.ExploitLevelID,
		}
		findings = append(findings, f)
	}
	return findings
}

func isASCIIUpperStart(s string) bool {
	if s == "" {
		return false
	}
	b := s[0]
	if b < 'A' || b > 'Z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// OpenSCACLIOptions 配置 opensca-cli 调用。
type OpenSCACLIOptions struct {
	Bin        string
	ConfigPath string
	Timeout    time.Duration
}

// RunOpenSCACLI 调用 opensca-cli 并解析输出。
// 失败如实返回错误（调用方登记降级并按无 openSCA 结果继续），不回落 demo 数据。
func RunOpenSCACLI(ctx context.Context, projectPath string, opts OpenSCACLIOptions) (OpenSCAResult, error) {
	empty := OpenSCAResult{Components: []Component{}, Vulnerabilities: []Vulnerability{}, RawJSON: map[string]any{}}
	if strings.TrimSpace(opts.Bin) == "" {
		return empty, fmt.Errorf("未配置 opensca-cli 路径")
	}
	if info, err := os.Stat(opts.Bin); err != nil || info.IsDir() {
		return empty, fmt.Errorf("opensca-cli 不存在: %s", opts.Bin)
	}
	tmpDir, err := os.MkdirTemp("", "opensca-cli-")
	if err != nil {
		return empty, fmt.Errorf("创建临时目录失败: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	outputPath := filepath.Join(tmpDir, "output.json")
	args := []string{"-path", projectPath}
	if opts.ConfigPath != "" {
		args = append(args, "-config", opts.ConfigPath)
	}
	args = append(args, "-out", outputPath)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, opts.Bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if runCtx.Err() == context.DeadlineExceeded {
		return empty, fmt.Errorf("opensca-cli 调用超时（%s）", timeout)
	}
	// stdout 可能混有 banner：从首个 { 开始尝试解析
	if raw := decodeFirstJSONObject(stdout.Bytes()); raw != nil {
		return ParseOpenSCARaw(raw), nil
	}
	if data, readErr := os.ReadFile(outputPath); readErr == nil && len(bytes.TrimSpace(data)) > 0 {
		var raw map[string]any
		if jsonErr := json.Unmarshal(data, &raw); jsonErr == nil {
			return ParseOpenSCARaw(raw), nil
		}
	}
	if runErr != nil {
		return empty, fmt.Errorf("opensca-cli 执行失败: %v; stderr=%s", runErr, strings.TrimSpace(truncateRunes(stderr.String(), 300)))
	}
	return empty, fmt.Errorf("opensca-cli 未返回有效 JSON 输出")
}

func decodeFirstJSONObject(data []byte) map[string]any {
	text := bytes.TrimSpace(data)
	if len(text) == 0 {
		return nil
	}
	idx := bytes.IndexByte(text, '{')
	if idx < 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(text[idx:]))
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return nil
	}
	return raw
}
