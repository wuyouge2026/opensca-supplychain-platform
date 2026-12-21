// opensca-rulehub 是 RuleHub 的 Go 实现（Phase 1 核心：存储/打包/发布/增量包/API）。
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"opensca/go/internal/rulehub"
)

var buildVersion = ""

func main() {
	sub := "serve"
	if len(os.Args) > 1 {
		sub = os.Args[1]
	}
	cfg := rulehub.LoadConfig()
	if buildVersion != "" {
		cfg.Version = buildVersion
	}
	if sub == "version" {
		fmt.Println(cfg.Version)
		return
	}
	if sub != "serve" {
		fmt.Fprintf(os.Stderr, "usage: opensca-rulehub [serve|version]\n")
		os.Exit(2)
	}
	if err := cfg.EnsureDirs(); err != nil {
		log.Fatalf("创建 RuleHub 数据目录失败: %v", err)
	}
	store, err := rulehub.NewStore(cfg.DBPath())
	if err != nil {
		log.Fatalf("打开 RuleHub 数据库失败: %v", err)
	}
	defer store.Close()
	tokens, generated := rulehub.LoadTokens()
	if generated && len(tokens) > 0 {
		// 与 Python 版一致：未配置凭据时仅允许向控制台输出一次一次性管理员 Token。
		log.Printf("[rulehub] RULEHUB_TOKENS 未配置，已生成一次性管理员 Token: admin:%s", tokens[0].Token)
	}
	server, err := rulehub.NewServer(cfg, store, rulehub.NewTokenRegistry(tokens))
	if err != nil {
		log.Fatalf("初始化 RuleHub 失败: %v", err)
	}
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	httpServer := &http.Server{Addr: addr, Handler: server.Handler(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		log.Printf("opensca-rulehub listening on %s (version=%s)", addr, cfg.Version)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP 服务异常退出: %v", err)
		}
	}()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}
