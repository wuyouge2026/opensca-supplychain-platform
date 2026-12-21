// rulehub-client 是 RuleHub 的 Go 版节点更新代理（替代 rulehub_client Python CLI）。
//
// 用法：
//
//	rulehub-client status --hub http://127.0.0.1:8300 --token <reader> --root ./libpack
//	rulehub-client update --hub ... --token ... --root ... [--channels a,b] [--force] [--json]
//	rulehub-client daemon --hub ... --token ... --root ... [--interval 3600] [--channels a,b] [--force]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"opensca/go/internal/rulehub"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "status":
		os.Exit(cmdStatus(args))
	case "update":
		os.Exit(cmdUpdate(args))
	case "daemon":
		os.Exit(cmdDaemon(args))
	case "version":
		fmt.Println(rulehub.ClientVersion)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rulehub-client [status|update|daemon|version] --hub URL --token TOKEN [--root ./libpack]")
}

func parseCommon(fs *flag.FlagSet) (hub, token, root *string) {
	hub = fs.String("hub", "", "RuleHub 服务地址")
	token = fs.String("token", "", "reader Token")
	root = fs.String("root", "./libpack", "libpack 根目录（OPENSCA_LIBPACK_ROOT 指向的同一路径）")
	return
}

func buildUpdater(hub, token, root string) (*rulehub.Updater, error) {
	if strings.TrimSpace(hub) == "" || strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("--hub 与 --token 必填")
	}
	client := rulehub.NewHubClient(hub, token)
	return rulehub.NewUpdater(client, root)
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	hub, token, root := parseCommon(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	updater, err := buildUpdater(*hub, *token, *root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	health, err := updater.HubHealth()
	if err != nil {
		fmt.Fprintln(os.Stderr, "查询 RuleHub 失败:", err)
		return 1
	}
	fmt.Printf("RuleHub %v @ %s — %v\n", health["version"], *hub, health["status"])
	applied := updater.AppliedVersions()
	if len(applied) == 0 {
		fmt.Println("本地尚无已应用版本（执行 update 后生成）")
		return 0
	}
	names := make([]string, 0, len(applied))
	for ch := range applied {
		names = append(names, ch)
	}
	sort.Strings(names)
	for _, ch := range names {
		fmt.Printf("  %-20s %s\n", ch, applied[ch])
	}
	return 0
}

func splitChannels(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func cmdUpdate(args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	hub, token, root := parseCommon(fs)
	channels := fs.String("channels", "", "逗号分隔通道名，缺省全部")
	force := fs.Bool("force", false, "版本一致也重新应用")
	asJSON := fs.Bool("json", false, "以 JSON 输出每通道结果（供程序化调用解析）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	updater, err := buildUpdater(*hub, *token, *root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	results := updater.Update(splitChannels(*channels), *force)
	failed := 0
	if *asJSON {
		raw, _ := json.Marshal(results)
		fmt.Println(string(raw))
		for _, r := range results {
			if r["action"] == "failed" {
				failed++
			}
		}
		if failed > 0 {
			return 1
		}
		return 0
	}
	for _, r := range results {
		switch r["action"] {
		case "failed":
			failed++
			fmt.Printf("[FAIL] %v: %v\n", r["channel"], r["error"])
		case "no-version":
			fmt.Printf("[SKIP] %v: 服务端尚无版本\n", r["channel"])
		default:
			line := fmt.Sprintf("[OK]   %v: %v -> %v", r["channel"], r["action"], r["version"])
			if kind, _ := r["kind"].(string); kind != "" {
				line += " (" + kind + ")"
			}
			fmt.Println(line)
		}
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func cmdDaemon(args []string) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	hub, token, root := parseCommon(fs)
	channels := fs.String("channels", "", "逗号分隔通道名，缺省全部")
	force := fs.Bool("force", false, "版本一致也重新应用")
	interval := fs.Int("interval", 3600, "检查间隔秒数")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	updater, err := buildUpdater(*hub, *token, *root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Printf("常驻模式：每 %ds 检查一次；Ctrl+C 退出\n", *interval)
	for {
		results := updater.Update(splitChannels(*channels), *force)
		for _, r := range results {
			if r["action"] == "failed" {
				fmt.Fprintf(os.Stderr, "[WARN] %v: %v\n", r["channel"], r["error"])
			}
		}
		if *interval <= 0 {
			return 0
		}
		time.Sleep(time.Duration(*interval) * time.Second)
	}
}
