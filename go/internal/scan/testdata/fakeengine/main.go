// fakeengine 是 golden 测试用的假外部引擎：按可执行文件名（trivy/semgrep/
// osv-scanner/zizmor）回放 testdata/inputs 下的固定输出，不访问网络。
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	name := strings.ToLower(strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe"))
	inputsDir := os.Getenv("OPENSCA_FAKE_INPUTS")
	if inputsDir == "" {
		fmt.Fprintln(os.Stderr, "OPENSCA_FAKE_INPUTS not set")
		os.Exit(3)
	}
	args := os.Args[1:]
	hasArg := func(flag string) bool {
		for _, a := range args {
			if a == flag {
				return true
			}
		}
		return false
	}
	readInput := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(inputsDir, name))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read fixture %s: %v\n", name, err)
			os.Exit(4)
		}
		return data
	}
	switch name {
	case "opensca-cli":
		outPath := ""
		for i, a := range args {
			if a == "-out" && i+1 < len(args) {
				outPath = args[i+1]
			}
		}
		if outPath == "" {
			os.Stdout.Write(readInput("opensca.json"))
			return
		}
		if err := os.WriteFile(outPath, readInput("opensca.json"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write opensca output: %v\n", err)
			os.Exit(6)
		}
	case "trivy":
		if hasArg("--version") {
			fmt.Println("0.76.0-fake")
			return
		}
		if hasArg("cyclonedx") {
			os.Stdout.Write(readInput("dependency_doc.json"))
			return
		}
		os.Stdout.Write(readInput("trivy.json"))
	case "semgrep":
		if hasArg("--version") {
			fmt.Println("1.185.0-fake")
			return
		}
		os.Stdout.Write(readInput("semgrep.json"))
	case "osv-scanner":
		if hasArg("--version") {
			fmt.Println("2.7.1-fake")
			return
		}
		outPath := ""
		for i, a := range args {
			if a == "--output" && i+1 < len(args) {
				outPath = args[i+1]
			}
		}
		if outPath == "" {
			fmt.Fprintln(os.Stderr, "missing --output")
			os.Exit(5)
		}
		if err := os.WriteFile(outPath, readInput("osv.json"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write osv output: %v\n", err)
			os.Exit(6)
		}
	case "zizmor":
		os.Stdout.Write(readInput("zizmor.sarif"))
	default:
		fmt.Fprintf(os.Stderr, "unknown fake engine: %s\n", name)
		os.Exit(2)
	}
}
