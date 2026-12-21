package scanjob

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// 本文件实现 Go 扫描阶段 → opensca-ai sidecar 的 DepReach 适配（Phase 3c，design.md D-3）：
//   POST {OPENSCA_AI_URL}/api/internal/depreach/scan
//   请求: {"project_path": "<共享工作目录内路径>", "depreach_path": "<模块目录>"}
//   响应: {"findings": [<标准化发现>], "skipped_reason": "", "elapsed_ms": 123}
// 任何“无法分析”的原因都走 skipped_reason（与 Python DepreachStage 的降级语义一致）。

const depReachMaxResponseBytes = 64 << 20

type depReachScanRequest struct {
	ProjectPath  string `json:"project_path"`
	DepreachPath string `json:"depreach_path,omitempty"`
}

type depReachScanResponse struct {
	Findings      []map[string]any `json:"findings"`
	SkippedReason string           `json:"skipped_reason"`
	ElapsedMS     int              `json:"elapsed_ms"`
}

func (r *ScanRunner) depReachAIURL() string {
	if v := strings.TrimSpace(r.AIURL); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("OPENSCA_AI_URL"))
}

func (r *ScanRunner) depReachToken() string {
	if v := strings.TrimSpace(r.InternalToken); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("OPENSCA_INTERNAL_TOKEN"))
}

// scanDepReach 调用 opensca-ai sidecar 执行 DepReach，并返回标准化发现或降级原因。
func (r *ScanRunner) scanDepReach(ctx context.Context, projectPath, depreachPath string) ([]map[string]any, string, error) {
	base := r.depReachAIURL()
	if base == "" {
		return nil, "", fmt.Errorf("未配置 OPENSCA_AI_URL，无法调用 DepReach sidecar")
	}
	payload, err := json.Marshal(depReachScanRequest{
		ProjectPath:  projectPath,
		DepreachPath: strings.TrimSpace(depreachPath),
	})
	if err != nil {
		return nil, "", fmt.Errorf("序列化 DepReach 请求失败: %w", err)
	}
	url := strings.TrimRight(base, "/") + "/api/internal/depreach/scan"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, "", fmt.Errorf("构造 DepReach 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token := r.depReachToken(); token != "" {
		req.Header.Set("X-Internal-Token", token)
	}
	client := r.DepReachHTTPClient
	if client == nil {
		// sidecar 自身默认 600s 超时并会返回 skipped_reason；客户端留出清理余量。
		client = &http.Client{Timeout: 15 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("调用 DepReach sidecar 失败（%s）: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, depReachMaxResponseBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("读取 DepReach sidecar 响应失败: %w", err)
	}
	if len(body) > depReachMaxResponseBytes {
		return nil, "", fmt.Errorf("DepReach sidecar 响应过大（>%dMB）", depReachMaxResponseBytes>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if len(detail) > 400 {
			detail = detail[len(detail)-400:]
		}
		return nil, "", fmt.Errorf("DepReach sidecar 返回 HTTP %d: %s", resp.StatusCode, detail)
	}
	var out depReachScanResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, "", fmt.Errorf("解析 DepReach sidecar 响应失败: %w", err)
	}
	if out.Findings == nil {
		out.Findings = []map[string]any{}
	}
	return out.Findings, strings.TrimSpace(out.SkippedReason), nil
}
