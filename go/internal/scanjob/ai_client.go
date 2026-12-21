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

	"opensca/go/internal/scan"
)

// 本文件实现 Go 扫描核心 → opensca-ai sidecar 的扫描期 AI 能力适配（Phase 3d）：
//   - POST {OPENSCA_AI_URL}/api/internal/ai/malicious      批量 AI 恶意包检测
//   - POST {OPENSCA_AI_URL}/api/internal/ai/version-ranges 批量版本区间抽取（正则 + LLM 回退）
// Go 主服务保持 stdlib-only；模型推理与 LLM 外发（含出口白名单）由 sidecar 统一承接。

const aiMaxResponseBytes = 64 << 20

type aiMaliciousRequest struct {
	Components []scan.Component `json:"components"`
	ModelPath  string           `json:"model_path"`
	Threshold  float64          `json:"threshold"`
}

type aiMaliciousResponse struct {
	Findings       []scan.Finding `json:"findings"`
	DetectorStatus map[string]any `json:"detector_status"`
}

type aiVersionRangeRequest struct {
	Items       []scan.VersionRangeItem `json:"items"`
	EnableLLM   bool                    `json:"enable_llm"`
	LLMAPIKey   string                  `json:"llm_api_key"`
	LLMEndpoint string                  `json:"llm_endpoint"`
}

type aiVersionRangeResponse struct {
	Results []scan.VersionRangeResult `json:"results"`
}

func (r *ScanRunner) aiSidecarURL() string {
	if v := strings.TrimSpace(r.AIURL); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("OPENSCA_AI_URL"))
}

func (r *ScanRunner) aiHTTPClient() *http.Client {
	if r.AIHTTPClient != nil {
		return r.AIHTTPClient
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (r *ScanRunner) postAISidecar(ctx context.Context, path string, payload any, out any) error {
	base := r.aiSidecarURL()
	if base == "" {
		return fmt.Errorf("未配置 OPENSCA_AI_URL，无法调用 opensca-ai sidecar")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("序列化 AI sidecar 请求失败: %w", err)
	}
	url := strings.TrimRight(base, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("构造 AI sidecar 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token := r.depReachToken(); token != "" {
		req.Header.Set("X-Internal-Token", token)
	}
	resp, err := r.aiHTTPClient().Do(req)
	if err != nil {
		return fmt.Errorf("调用 AI sidecar 失败（%s）: %w", url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, aiMaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("读取 AI sidecar 响应失败: %w", err)
	}
	if len(raw) > aiMaxResponseBytes {
		return fmt.Errorf("AI sidecar 响应过大（>%dMB）", aiMaxResponseBytes>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(raw))
		if len(detail) > 400 {
			detail = detail[len(detail)-400:]
		}
		return fmt.Errorf("AI sidecar 返回 HTTP %d: %s", resp.StatusCode, detail)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("解析 AI sidecar 响应失败: %w", err)
	}
	return nil
}

// scanAIMalicious 调 AI sidecar 批量检测恶意包。
func (r *ScanRunner) scanAIMalicious(ctx context.Context, components []scan.Component, modelPath string, threshold float64) ([]scan.Finding, map[string]any, string, error) {
	if components == nil {
		components = []scan.Component{}
	}
	payload := aiMaliciousRequest{Components: components, ModelPath: strings.TrimSpace(modelPath), Threshold: threshold}
	var resp aiMaliciousResponse
	if err := r.postAISidecar(ctx, "/api/internal/ai/malicious", payload, &resp); err != nil {
		return nil, nil, "", err
	}
	if resp.Findings == nil {
		resp.Findings = []scan.Finding{}
	}
	return resp.Findings, resp.DetectorStatus, "", nil
}

// scanVersionRanges 调 AI sidecar 批量抽取受影响版本区间（正则优先、LLM 回退）。
func (r *ScanRunner) scanVersionRanges(ctx context.Context, items []scan.VersionRangeItem, enableLLM bool, llmAPIKey, llmEndpoint string) ([]scan.VersionRangeResult, string, error) {
	if len(items) == 0 {
		return []scan.VersionRangeResult{}, "", nil
	}
	payload := aiVersionRangeRequest{
		Items:       items,
		EnableLLM:   enableLLM,
		LLMAPIKey:   llmAPIKey,
		LLMEndpoint: llmEndpoint,
	}
	var resp aiVersionRangeResponse
	if err := r.postAISidecar(ctx, "/api/internal/ai/version-ranges", payload, &resp); err != nil {
		return nil, "", err
	}
	if resp.Results == nil {
		resp.Results = []scan.VersionRangeResult{}
	}
	return resp.Results, "", nil
}
