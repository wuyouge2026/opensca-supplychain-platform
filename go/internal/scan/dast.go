package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// 本文件是 Python core/engines/dast_engine.py（Nuclei 本地 CLI 模式）的 Go 移植（Phase 3d）。
//   - 工具：nuclei CLI（-j JSONL / JSON 数组输出）；镜像默认未预置 nuclei，需在部署时提供 dast_path；
//   - 出站安全：阶段执行前由 guard.ValidateOutboundURL 校验目标 URL（拒绝本机/私网，除非
//     OPENSCA_ALLOWED_OUTBOUND_HOSTS 显式放行），避免 SSRF 扫描；
//   - 归一化字段与 Python _normalize_nuclei 对齐，合并走 MergeExternalFindings(source=dast,
//     category=dynamic_security, defaultRule=DAST_UNKNOWN)。

func nucleiSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "info":
		return "info"
	}
	return "medium"
}

func nucleiCWE(info map[string]any) string {
	classification, _ := info["classification"].(map[string]any)
	if classification == nil {
		return ""
	}
	raw, ok := classification["cwe-id"]
	if !ok || raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, fmt.Sprint(item))
		}
		return strings.Join(parts, ",")
	default:
		return fmt.Sprint(v)
	}
}

func nucleiCVSS(info map[string]any) float64 {
	classification, _ := info["classification"].(map[string]any)
	if classification == nil {
		return 0
	}
	return getFloat(classification, "cvss-score", 0)
}

// NormalizeNucleiEntry 对齐 DASTEngine._normalize_nuclei。
func NormalizeNucleiEntry(entry map[string]any, runMode string) map[string]any {
	info, _ := entry["info"].(map[string]any)
	if info == nil {
		info = map[string]any{}
	}
	matchedAt := getStr(entry, "matched-at", "")
	description := getStr(info, "description", "")
	if description == "" {
		description = matchedAt
	}
	return map[string]any{
		"id":          getStr(entry, "template-id", "DAST-UNKNOWN"),
		"name":        getStr(info, "name", "未知漏洞"),
		"description": description,
		"severity":    nucleiSeverity(getStr(info, "severity", "medium")),
		"url":         matchedAt,
		"type":        "dast",
		"extra_data": map[string]any{
			"template_id":  getStr(entry, "template-id", ""),
			"matcher_name": getStr(entry, "matcher-name", ""),
			"type":         getStr(entry, "type", ""),
			"cwe_id":       nucleiCWE(info),
			"cvss_score":   nucleiCVSS(info),
			"source":       "nuclei",
			"run_mode":     runMode,
		},
	}
}

// ParseNucleiOutput 解析 nuclei -o 输出：兼容 JSON 数组与 JSONL。
func ParseNucleiOutput(raw []byte, runMode string) []map[string]any {
	entries := []map[string]any{}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return entries
	}
	if strings.HasPrefix(text, "[") {
		var parsed []map[string]any
		if err := json.Unmarshal([]byte(text), &parsed); err == nil {
			entries = parsed
		}
	} else {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var item map[string]any
			if err := json.Unmarshal([]byte(line), &item); err == nil {
				entries = append(entries, item)
			}
		}
	}
	out := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		if entry != nil {
			out = append(out, NormalizeNucleiEntry(entry, runMode))
		}
	}
	return out
}

// RunNuclei 执行本地 nuclei CLI 并解析结果。
func RunNuclei(ctx context.Context, bin, targetURL, templatesDir string, timeout time.Duration) ([]map[string]any, error) {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		return nil, fmt.Errorf("未配置 DAST 工具路径（dast_path，需 nuclei CLI）")
	}
	info, err := os.Stat(bin)
	if err != nil || info.IsDir() {
		return nil, fmt.Errorf("DAST 工具不存在: %s", bin)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		return nil, fmt.Errorf("DAST 工具不可执行: %s", bin)
	}
	outFile, err := os.CreateTemp("", "opensca-nuclei-*.json")
	if err != nil {
		return nil, fmt.Errorf("创建 Nuclei 输出文件失败: %w", err)
	}
	outPath := outFile.Name()
	_ = outFile.Close()
	defer os.Remove(outPath)

	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{
		"-target", targetURL,
		"-j",
		"-o", outPath,
		"-severity", "critical,high,medium",
		"-nc",
	}
	if strings.TrimSpace(templatesDir) != "" {
		args = append(args, "-t", strings.TrimSpace(templatesDir))
	}
	args = append(args, "-duc")
	cmd := exec.CommandContext(runCtx, bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	runErr := cmd.Run()
	if runCtx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("Nuclei 扫描超时（%s）", timeout)
	}
	raw, readErr := os.ReadFile(outPath)
	if readErr == nil && len(bytes.TrimSpace(raw)) > 0 {
		if parseErr := validateNucleiOutput(raw); parseErr != nil {
			if runErr != nil {
				return nil, fmt.Errorf("Nuclei 扫描失败: %v（输出损坏: %v）", runErr, parseErr)
			}
			return nil, fmt.Errorf("Nuclei 输出不是合法 JSON: %w", parseErr)
		}
		return ParseNucleiOutput(raw, "local"), nil
	}
	if runErr != nil {
		detail := strings.TrimSpace(buf.String())
		if len(detail) > 300 {
			detail = detail[len(detail)-300:]
		}
		return nil, fmt.Errorf("Nuclei 扫描失败: %v%s", runErr, detailSuffix(detail))
	}
	return []map[string]any{}, nil
}

func validateNucleiOutput(raw []byte) error {
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, "[") {
		var items []json.RawMessage
		if err := json.Unmarshal([]byte(text), &items); err != nil {
			return err
		}
		for _, item := range items {
			var obj map[string]any
			if err := json.Unmarshal(item, &obj); err != nil {
				return err
			}
		}
		return nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			return err
		}
	}
	return nil
}

func detailSuffix(detail string) string {
	if detail == "" {
		return ""
	}
	return "（" + detail + "）"
}
