// opensca-scanner 是 Go 版扫描 CLI（Phase 2）：参数与输出尽量兼容 Python
// opensca_scanner.cli.entry scan 的常用选项；报告 JSON schema 与 Python 一致。
//
// 用法：
//
//	opensca-scanner scan <project-path> --format json --output-dir ./out \
//	  --trivy-path /usr/local/bin/trivy --semgrep-path /usr/local/bin/semgrep \
//	  --osvscanner-path /usr/local/bin/osv-scanner --zizmor-path /usr/local/bin/zizmor
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"opensca/go/internal/scan"
)

var buildVersion = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println(buildVersion)
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "help", "-h", "--help":
		usage()
	default:
		// 兼容直接传项目路径（Python CLI 的默认命令形态）
		os.Exit(runScan(os.Args[1:]))
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  opensca-scanner scan <project-path> [flags]
  opensca-scanner version

Flags for scan:
  -f, --format strings            输出格式，逗号分隔（json, cyclonedx；默认 json）
  -o, --output-dir string         报告输出目录（默认 ./output）
      --rules-dir string          规则数据目录（默认 $OPENSCA_RULES_DIR 或内置相对路径）
      --opensca-cli string        opensca-cli 可执行文件路径（可选）
      --trivy-path string         trivy 可执行文件路径（可选）
      --trivy-scan-type string    fs | image（默认 fs）
      --semgrep-path string       semgrep 可执行文件路径（可选）
      --semgrep-config string     semgrep 规则配置（默认 auto）
      --osvscanner-path string    osv-scanner 可执行文件路径（可选）
      --zizmor-path string        zizmor 可执行文件路径（可选）
      --enable-cicd-check         启用 zizmor CI/CD 工作流检测
      --engines strings           启用的引擎名单（逗号分隔；留空=全部）
      --dedup-strategy string     standard | aggressive | minimal | none
      --offline                   离线模式（trivy/osv 不联网更新库）
      --no-cn-vuln / --no-malicious / --no-source-risk / --no-version-policy / --no-license-check
      --json-stdout               将 report JSON 输出到 stdout
      --weights string            weights.yaml 路径（默认 $OPENSCA_WEIGHTS_PATH）
      --vex string                VEX 文档路径或 JSON 字符串（CycloneDX-VEX / OpenVEX）
      --libpack string            libpack 根目录（加载 KEV/EPSS 情报；默认 $OPENSCA_LIBPACK_ROOT）
`)
}

func runScan(args []string) int {
	// 支持 “scan <path> ...” 与 “<path> ...”
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	formats := fs.String("format", "json", "输出格式，逗号分隔")
	fs.StringVar(formats, "f", "json", "输出格式，逗号分隔")
	outputDir := fs.String("output-dir", "./output", "报告输出目录")
	fs.StringVar(outputDir, "o", "./output", "报告输出目录")
	rulesDir := fs.String("rules-dir", envOr("OPENSCA_RULES_DIR", ""), "规则数据目录")
	openscaCLI := fs.String("opensca-cli", envOr("OPENSCA_CLI_PATH", ""), "opensca-cli 路径")
	trivyPath := fs.String("trivy-path", envOr("OPENSCA_TRIVY_PATH", ""), "trivy 路径")
	trivyScanType := fs.String("trivy-scan-type", "fs", "trivy 扫描模式")
	semgrepPath := fs.String("semgrep-path", envOr("OPENSCA_SEMGREP_PATH", ""), "semgrep 路径")
	semgrepConfig := fs.String("semgrep-config", "auto", "semgrep 规则配置")
	osvPath := fs.String("osvscanner-path", envOr("OPENSCA_OSVSCANNER_PATH", ""), "osv-scanner 路径")
	depreachPath := fs.String("depreach-path", "", "DepReach 源码目录路径")
	jellyPath := fs.String("jelly-path", "", "Jelly CLI 路径")
	zizmorPath := fs.String("zizmor-path", envOr("OPENSCA_ZIZMOR_PATH", ""), "zizmor 路径")
	enableCicd := fs.Bool("enable-cicd-check", envBool("OPENSCA_ENABLE_CICD_CHECK", false), "启用 CI/CD 工作流检测")
	enableSecret := fs.Bool("enable-secret-scan", false, "启用敏感信息扫描")
	enableProvenance := fs.Bool("enable-provenance-check", false, "启用来来源证明检查")
	enableMisconfig := fs.Bool("enable-misconfig-check", false, "启用 IaC/镜像配置合规扫描")
	enableCnVuln := fs.Bool("cn-vuln", true, "启用国内漏洞库匹配")
	enableMalicious := fs.Bool("malicious", true, "启用恶意包检测")
	enableSourceRisk := fs.Bool("source-risk", true, "启用来源风险检测")
	enableVersionPolicy := fs.Bool("version-policy", true, "启用版本策略检测")
	enableLicense := fs.Bool("license-check", true, "启用许可证检测")
	engines := fs.String("engines", "", "启用的引擎名单（逗号分隔）")
	dedupStrategy := fs.String("dedup-strategy", "standard", "去重策略：standard|aggressive|minimal|none")
	offline := fs.Bool("offline", envBool("OPENSCA_OFFLINE", false), "离线模式")
	jsonStdout := fs.Bool("json-stdout", false, "输出 JSON 到 stdout")
	weightsPath := fs.String("weights", envOr("OPENSCA_WEIGHTS_PATH", ""), "weights.yaml 路径")
	vexDoc := fs.String("vex", "", "VEX 文档路径或 JSON 字符串（CycloneDX-VEX / OpenVEX）")
	libpackRoot := fs.String("libpack", envOr("OPENSCA_LIBPACK_ROOT", ""), "libpack 根目录（用于加载 KEV/EPSS 情报）")
	fs.Usage = usage

	// flag 包在首个非 flag 参数处停止解析；这里先尝试把第一个位置参数挪出来。
	positional := []string{}
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = append(positional, args[0])
		parseArgs = args[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		return 2
	}
	positional = append(positional, fs.Args()...)
	if len(positional) == 0 {
		fmt.Fprintln(os.Stderr, "缺少项目路径")
		usage()
		return 2
	}
	projectPath := positional[0]
	if strings.TrimSpace(*libpackRoot) != "" {
		// ThreatIntel 从 OPENSCA_LIBPACK_ROOT 读取 KEV/EPSS；显式 --libpack 优先。
		_ = os.Setenv("OPENSCA_LIBPACK_ROOT", *libpackRoot)
	}

	cfg := scan.Config{
		ProjectPath:           projectPath,
		OutputDir:             *outputDir,
		Formats:               splitList(*formats),
		OpenSCABin:            *openscaCLI,
		TrivyBin:              *trivyPath,
		Trivy:                 scan.TrivyOptions{ScanType: *trivyScanType, Offline: *offline, Timeout: 300 * time.Second},
		SemgrepBin:            *semgrepPath,
		Semgrep:               scan.SemgrepOptions{Config: *semgrepConfig, Timeout: 300 * time.Second},
		OSVBin:                *osvPath,
		OSV:                   scan.OSVOptions{Offline: *offline, Timeout: 300 * time.Second},
		DepreachPath:          *depreachPath,
		JellyBin:              *jellyPath,
		ZizmorBin:             *zizmorPath,
		EnableCicdCheck:       *enableCicd,
		EnableSecretScan:      *enableSecret,
		EnableProvenanceCheck: *enableProvenance,
		EnableMisconfigCheck:  *enableMisconfig,
		RulesDir:              resolveRulesDir(*rulesDir),
		RuleFlags: scan.RuleFlags{
			CNVuln:        *enableCnVuln,
			Malicious:     *enableMalicious,
			SourceRisk:    *enableSourceRisk,
			VersionPolicy: *enableVersionPolicy,
			LicenseCheck:  *enableLicense,
		},
		HasRuleFlags:  true,
		DedupStrategy: *dedupStrategy,
		WeightsPath:   *weightsPath,
		VEXDocument:   *vexDoc,
		Progress: func(percent int, message string) {
			fmt.Fprintf(os.Stderr, "[%3d%%] %s\n", percent, message)
		},
	}
	if strings.TrimSpace(*engines) != "" {
		cfg.EnabledEngines = splitList(*engines)
	}

	s := &scan.Scanner{Config: cfg}
	report, err := s.Run(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "扫描失败: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "扫描完成：%d 个组件，%d 个发现，综合评分 %.2f (%s)\n",
		report.TotalComponents, len(report.AllFindings), report.OverallScore, report.OverallLevel)
	if *jsonStdout {
		data, err := scan.MarshalIndentNoEscape(scan.RenderReportJSON(report))
		if err != nil {
			fmt.Fprintf(os.Stderr, "序列化报告失败: %v\n", err)
			return 1
		}
		os.Stdout.Write(data)
	}
	return 0
}

func splitList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

// resolveRulesDir 决定规则数据目录：显式参数 > 环境变量 > 容器内默认路径 > 仓库开发路径。
func resolveRulesDir(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	candidates := []string{
		"/app/opensca_scanner/rules",
		"/app/rules",
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			return c
		}
	}
	return ""
}
