// opensca-go 是「Go 主 + 最小 Python sidecar」架构中的 Go 主服务：
// 承接 Spring 的内部 HTTP 契约（扫描任务/配置/侧车反代），Phase 0 提供
// 契约骨架与安全边界，扫描核心将在 Phase 2 接入。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"opensca/go/internal/artifacts"
	"opensca/go/internal/config"
	"opensca/go/internal/configstore"
	"opensca/go/internal/httpapi"
	"opensca/go/internal/leader"
	"opensca/go/internal/scanjob"
)

// buildVersion 由构建时 -ldflags "-X main.buildVersion=..." 注入。
var buildVersion = ""

func main() {
	sub := "serve"
	if len(os.Args) > 1 {
		sub = os.Args[1]
	}
	switch sub {
	case "version":
		fmt.Println(version())
		return
	case "import-config":
		os.Exit(runImportConfig(os.Args[2:]))
	case "refresh-activity":
		os.Exit(runRefreshActivity(os.Args[2:]))
	case "disable-legacy-ai":
		os.Exit(runDisableLegacyAI(os.Args[2:]))
	case "detection-quality":
		os.Exit(runDetectionQuality(os.Args[2:]))
	case "scan-registries":
		os.Exit(runRegistryScan(os.Args[2:]))
	case "serve":
	default:
		fmt.Fprintf(os.Stderr, "usage: opensca-go [serve|import-config|refresh-activity|disable-legacy-ai|detection-quality|scan-registries|version]\n")
		os.Exit(2)
	}
	cfg := config.Load()
	if buildVersion != "" {
		cfg.Version = buildVersion
	}
	if cleaned := scanjob.CleanupStaleWorkDirs(cfg.ScanWorkRoot, 24*time.Hour, time.Now()); cleaned > 0 {
		log.Printf("已清理残留扫描工作目录 %d 个", cleaned)
	}
	var runner scanjob.Runner
	switch strings.ToLower(strings.TrimSpace(cfg.RunnerMode)) {
	case "scan":
		store, desc, err := artifacts.FromEnv()
		if err != nil {
			log.Fatalf("初始化对象存储失败: %v", err)
		}
		log.Printf("扫描执行器: Go scan core（对象存储: %s）", desc)
		runner = &scanjob.ScanRunner{
			Store:                store,
			RulesDir:             cfg.RulesDir,
			WorkRoot:             cfg.ScanWorkRoot,
			AllowedOutboundHosts: cfg.AllowedOutboundHosts,
			DocURL:               cfg.DocURL,
			AIURL:                cfg.AIURL,
			InternalToken:        cfg.InternalToken,
		}
	case "", "unavailable":
		// 默认：占位 Runner 如实失败（不返回假结果）
	default:
		log.Fatalf("未知的 OPENSCA_GO_RUNNER: %q（支持 unavailable | scan）", cfg.RunnerMode)
	}
	server, err := httpapi.New(cfg, runner)
	if err != nil {
		log.Fatalf("opensca-go 启动失败: %v", err)
	}
	defer func() {
		if err := server.Close(); err != nil {
			log.Printf("关闭服务资源失败: %v", err)
		}
	}()
	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	schedulerLease, err := leader.New(cfg.RedisURL)
	if err != nil {
		log.Fatalf("初始化调度租约客户端失败: %v", err)
	}
	if schedulerLease != nil {
		defer func() { _ = schedulerLease.Close() }()
	}
	startActivityRefresher(ctx, cfg, schedulerLease)
	startRulehubUpdater(ctx, schedulerLease)
	startQualityChecker(ctx, schedulerLease)
	startIntelCollector(ctx, schedulerLease)
	startRegistryScanner(ctx, schedulerLease)
	go func() {
		log.Printf("opensca-go listening on %s (version=%s)", cfg.Addr, cfg.Version)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP 服务异常退出: %v", err)
		}
	}()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}

// runImportConfig 实现 `opensca-go import-config`：切流前把旧 Python 扫描服务的系统配置
// （/api/internal/system/config）导入 Go 的配置 JSON 文件，并默认强制关闭全局 AI/LLM
// （切流前决策：AI 能力待 sidecar adapter 后再开启）。
func runImportConfig(args []string) int {
	fs := flag.NewFlagSet("import-config", flag.ContinueOnError)
	cfg := config.Load()
	fromURL := fs.String("url", "", "待导入配置的服务根地址（不含 /api；旧 Python api 已删除，需显式指定）")
	token := fs.String("token", cfg.InternalToken, "内部凭据 X-Internal-Token")
	out := fs.String("out", envOr("OPENSCA_GO_CONFIG_FILE", cfg.ConfigFile), "输出配置 JSON 路径")
	disableAI := fs.Bool("disable-ai", true, "导入时强制 ai_enabled=false / llm_enabled=false")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := configstore.ImportFromURL(ctx, &http.Client{Timeout: 30 * time.Second}, *fromURL, *token, *out, *disableAI)
	if err != nil {
		fmt.Fprintf(os.Stderr, "import-config 失败: %v\n", err)
		return 1
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(raw))
	return 0
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func version() string {
	cfg := config.Load()
	if buildVersion != "" {
		return buildVersion
	}
	return cfg.Version
}
