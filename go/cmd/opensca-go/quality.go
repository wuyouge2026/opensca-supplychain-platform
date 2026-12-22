package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"opensca/go/internal/leader"
	"opensca/go/internal/quality"
)

// runDetectionQuality 实现 `opensca-go detection-quality`（替代旧 Celery detection_quality_task）：
// 评估带标签恶意包数据集的 precision/recall/F1/误报率，产物落 OPENSCA_QUALITY_OUT_DIR（默认 /app/data/quality）。
func runDetectionQuality(args []string) int {
	fs := flag.NewFlagSet("detection-quality", flag.ContinueOnError)
	dataset := fs.String("dataset", "", "数据集 JSON 路径（缺省取最新 real-dataset-*.json）")
	libpack := fs.String("libpack", os.Getenv("OPENSCA_LIBPACK_ROOT"), "libpack 根目录")
	out := fs.String("out", envOr("OPENSCA_QUALITY_OUT_DIR", "/app/data/quality"), "输出目录")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	report, jsonPath, mdPath, err := runQuality(*dataset, *libpack, *out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "detection-quality 失败: %v\n", err)
		return 1
	}
	_ = report
	raw, _ := json.MarshalIndent(map[string]any{"json": jsonPath, "markdown": mdPath}, "", "  ")
	fmt.Println(string(raw))
	return 0
}

func runQuality(dataset, libpack, outDir string) (map[string]any, string, string, error) {
	datasetPath, err := quality.DefaultDatasetPath(dataset)
	if err != nil {
		return nil, "", "", err
	}
	report, err := quality.Evaluate(datasetPath, libpack)
	if err != nil {
		return nil, "", "", err
	}
	jsonPath, mdPath, err := quality.WriteOutputs(report, outDir, time.Now())
	if err != nil {
		return nil, "", "", err
	}
	return report, jsonPath, mdPath, nil
}

// startQualityChecker 按 OPENSCA_GO_QUALITY_CHECK_INTERVAL（默认 168h=每周）运行检测质量自检；
// <=0 关闭。旧 beat 的 detection_quality_task 通过 OPENSCA_GO_OWNS_DETECTION_QUALITY=1 跳过。
func startQualityChecker(ctx context.Context, lease *leader.Lease) {
	interval := 168 * time.Hour
	if raw := strings.TrimSpace(os.Getenv("OPENSCA_GO_QUALITY_CHECK_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			log.Printf("OPENSCA_GO_QUALITY_CHECK_INTERVAL 非法（%s），使用默认 168h", raw)
		} else if d <= 0 {
			return
		} else {
			interval = d
		}
	}
	outDir := strings.TrimSpace(os.Getenv("OPENSCA_QUALITY_OUT_DIR"))
	if outDir == "" {
		outDir = "/app/data/quality"
	}
	libpack := strings.TrimSpace(os.Getenv("OPENSCA_LIBPACK_ROOT"))
	go func() {
		run := func() {
			if !acquireSchedulerLease(ctx, lease, "quality-check", interval) {
				return
			}
			report, jsonPath, mdPath, err := runQuality("", libpack, outDir)
			if err != nil {
				log.Printf("检测质量自检失败: %v", err)
				return
			}
			metrics, _ := report["metrics"].(map[string]any)
			log.Printf("检测质量自检完成: %v | %s | %s", metrics, jsonPath, mdPath)
		}
		run()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
}
