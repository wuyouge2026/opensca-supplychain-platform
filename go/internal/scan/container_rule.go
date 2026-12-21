package scan

import (
	"os"
	"regexp"
	"strings"
)

// 本文件是 Python core/rules/container_config.py 的 Go 移植（CONTAINER-CONFIG-001）。
// 规则按 priority=55 最后执行，仅当 ScanEngine.enable_container_check=true。

type containerCheck struct {
	id             string
	name           string
	description    string
	severity       string
	pattern        *regexp.Regexp
	expectMatch    bool
	recommendation string
	cisID          string
}

var containerChecks = []containerCheck{
	{
		id: "CONTAINER-ROOT-USER", name: "容器以 root 用户运行",
		description: "Dockerfile 未指定非 root 用户，默认以 root 运行", severity: "high",
		pattern:        regexp.MustCompile(`(?m)^USER\s+\w+`),
		expectMatch:    true,
		recommendation: "在 Dockerfile 中添加 USER 指令切换到非 root 用户，如 USER appuser",
		cisID:          "4.1",
	},
	{
		id: "CONTAINER-PRIVILEGED", name: "容器以特权模式运行",
		description: "--privileged 标志授予容器所有 Linux 内核能力", severity: "critical",
		pattern:        regexp.MustCompile(`(--privileged|privileged:\s*true|privileged=true)`),
		expectMatch:    false,
		recommendation: "避免使用 --privileged，按需授予特定 --cap-add 权限",
		cisID:          "5.1",
	},
	{
		id: "CONTAINER-NO-HEALTHCHECK", name: "缺少健康检查配置",
		description: "Dockerfile 未定义 HEALTHCHECK 指令", severity: "low",
		pattern:        regexp.MustCompile(`HEALTHCHECK`),
		expectMatch:    true,
		recommendation: "添加 HEALTHCHECK 指令，如 HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1",
		cisID:          "4.6",
	},
	{
		id: "CONTAINER-EXPOSE-ALL", name: "端口暴露未明确指定",
		description: "EXPOSE 未指定或暴露了过多端口", severity: "medium",
		pattern:        regexp.MustCompile(`EXPOSE\s+(0\.0\.0\.0|0\.0\.0\.0:0|\*)`),
		expectMatch:    false,
		recommendation: "明确指定需要暴露的端口和协议，如 EXPOSE 8080/tcp",
		cisID:          "4.4",
	},
	{
		id: "CONTAINER-ADD-VS-COPY", name: "使用 ADD 而非 COPY",
		description: "ADD 指令具有自动解压/URL下载等隐式行为，建议使用更透明的 COPY", severity: "low",
		pattern:        regexp.MustCompile(`(?m)^ADD\s+`),
		expectMatch:    false,
		recommendation: "将 ADD 替换为 COPY，仅在需要自动解压 tar 时使用 ADD",
		cisID:          "4.3",
	},
	{
		id: "CONTAINER-NO-LABEL", name: "缺少标签元数据",
		description: "镜像未设置维护者/版本等关键标签", severity: "info",
		pattern:        regexp.MustCompile(`LABEL\s+`),
		expectMatch:    true,
		recommendation: "添加 LABEL 指令设置维护者、版本、描述等元数据",
		cisID:          "4.2",
	},
	{
		id: "CONTAINER-WGET-CURL", name: "不必要的调试工具",
		description: "Dockerfile 中安装了 curl/wget 等调试工具，可能增加攻击面", severity: "low",
		pattern:        regexp.MustCompile(`(apt-get\s+install.*curl|apk\s+add.*curl|yum\s+install.*curl)`),
		expectMatch:    false,
		recommendation: "使用多阶段构建，调试工具仅保留在 builder 阶段",
		cisID:          "4.7",
	},
	{
		id: "CONTAINER-LATEST-TAG", name: "使用 latest 标签",
		description: "FROM 指令使用 latest 标签会导致不可复现的构建", severity: "medium",
		pattern:        regexp.MustCompile(`FROM\s+.*:latest\b`),
		expectMatch:    false,
		recommendation: "指定明确的版本标签，如 FROM node:18-alpine 而非 FROM node:latest",
		cisID:          "4.5",
	},
	{
		id: "CONTAINER-BIND-ALL", name: "绑定到所有网络接口",
		description: "容器内应用绑定到 0.0.0.0 可能增加攻击面", severity: "medium",
		pattern:        regexp.MustCompile(`(0\.0\.0\.0:\d+|0\.0\.0\.0)`),
		expectMatch:    false,
		recommendation: "绑定到特定 IP 地址，仅在需要时绑定到 0.0.0.0",
		cisID:          "5.7",
	},
	{
		id: "CONTAINER-NO-CACHE", name: "未清理包管理器缓存",
		description: "安装包后未清理 apt/yum/apk 缓存，镜像体积增大", severity: "info",
		pattern:        regexp.MustCompile(`(apt-get\s+(install|update)|apk\s+add|yum\s+install)`),
		expectMatch:    true,
		recommendation: "在同一个 RUN 指令中安装并清理缓存，如 RUN apk add --no-cache pkg",
		cisID:          "4.8",
	},
}

var containerBaseScores = map[string]float64{
	"critical": 95, "high": 75, "medium": 55, "low": 30, "info": 10,
}

// FindDockerfilesForComponent 对齐 ContainerConfigRule._find_dockerfiles。
func FindDockerfilesForComponent(comp Component) []string {
	dockerfiles := []string{}
	seen := map[string]bool{}
	for _, p := range comp.Paths {
		if p == "" {
			continue
		}
		base := strings.ToLower(pyBasename(p))
		if base == "dockerfile" || base == "docker-compose.yml" || base == "docker-compose.yaml" || base == "containerfile" {
			if !seen[p] {
				seen[p] = true
				dockerfiles = append(dockerfiles, p)
			}
		}
		normalized := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
		if strings.Contains(normalized, "/docker/") || strings.Contains(normalized, "/dockerfile") {
			if !seen[p] {
				seen[p] = true
				dockerfiles = append(dockerfiles, p)
			}
		}
	}
	return dockerfiles
}

// HasAnyDockerfileComponents 判断是否存在任何带容器配置路径的组件（供 ContainerCheckStage 预检）。
func HasAnyDockerfileComponents(components []EnhancedComponent) bool {
	for _, ec := range components {
		if len(FindDockerfilesForComponent(ec.Component)) > 0 {
			return true
		}
	}
	return false
}

// AnalyzeContainerConfig 对齐 ContainerConfigRule.analyze。
func AnalyzeContainerConfig(comp Component) []Finding {
	findings := []Finding{}
	dockerPaths := FindDockerfilesForComponent(comp)
	if len(dockerPaths) == 0 {
		return findings
	}
	combined := ""
	for _, p := range dockerPaths {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		combined += string(data) + "\n"
	}
	if combined == "" {
		return findings
	}
	for _, check := range containerChecks {
		loc := check.pattern.FindString(combined)
		matched := loc != ""
		if check.expectMatch && !matched {
			baseScore, ok := containerBaseScores[check.severity]
			if !ok {
				baseScore = 30
			}
			f := NewFinding()
			f.RuleID = check.id
			f.RuleName = check.name
			f.Category = "code_quality"
			f.Severity = check.severity
			f.Description = check.description
			f.Recommendation = check.recommendation
			f.ComponentName = comp.Name
			f.ComponentVersion = comp.Version
			f.ExtraData = map[string]any{
				"base_score": baseScore,
				"cis_id":     check.cisID,
				"category":   "container_security",
			}
			findings = append(findings, f)
		} else if !check.expectMatch && matched {
			baseScore, ok := containerBaseScores[check.severity]
			if !ok {
				baseScore = 30
			}
			f := NewFinding()
			f.RuleID = check.id
			f.RuleName = check.name
			f.Category = "code_quality"
			f.Severity = check.severity
			f.Description = check.description
			f.Recommendation = check.recommendation
			f.ComponentName = comp.Name
			f.ComponentVersion = comp.Version
			f.ExtraData = map[string]any{
				"base_score":   baseScore,
				"cis_id":       check.cisID,
				"matched_text": truncateRunes(loc, 100),
				"category":     "container_security",
			}
			findings = append(findings, f)
		}
	}
	return findings
}
