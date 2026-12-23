package scanjob

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"opensca/go/internal/scan"
)

// reportRenderClient 调用 opensca-doc sidecar 的标准报告渲染端点
// （POST /api/internal/reports/render，契约见 Python service/routers/internal_report_render.py）：
//
//	请求: {"report": <Python Report 内部模型 dict>, "formats": ["html", "pdf"]}
//	响应: {"files": [{"format","filename","contentBase64"}], "failures": [{"format","reason"}]}
type reportRenderClient struct {
	DocURL        string
	InternalToken string
	Template      string
	HTTPClient    *http.Client
}

type renderedReportFile struct {
	Format        string `json:"format"`
	Filename      string `json:"filename"`
	ContentBase64 string `json:"contentBase64"`
}

type reportRenderFailure struct {
	Format string `json:"format"`
	Reason string `json:"reason"`
}

type reportRenderResponse struct {
	Files    []renderedReportFile  `json:"files"`
	Failures []reportRenderFailure `json:"failures"`
}

func (c *reportRenderClient) client() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

// render 请求 sidecar 渲染指定格式；HTTP/协议错误返回 error，
// 单格式失败在 failures 中返回（调用方决定是否失败）。
func (c *reportRenderClient) render(ctx context.Context, report map[string]any, formats []string) ([]renderedReportFile, []reportRenderFailure, error) {
	base := strings.TrimSpace(c.DocURL)
	if base == "" {
		return nil, nil, fmt.Errorf("未配置 OPENSCA_DOC_URL，无法渲染 HTML/PDF 报告（由 opensca-doc sidecar 承接）")
	}
	reqBody := map[string]any{"report": report, "formats": formats}
	if strings.TrimSpace(c.Template) != "" {
		reqBody["report_template"] = strings.TrimSpace(c.Template)
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, fmt.Errorf("序列化报告渲染请求失败: %w", err)
	}
	url := strings.TrimRight(base, "/") + "/api/internal/reports/render"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, fmt.Errorf("构造报告渲染请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.InternalToken != "" {
		req.Header.Set("X-Internal-Token", c.InternalToken)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("调用报告渲染服务失败（%s）: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
	if err != nil {
		return nil, nil, fmt.Errorf("读取报告渲染响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("报告渲染服务返回 %d: %s", resp.StatusCode, extractRenderError(body))
	}
	var parsed reportRenderResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, nil, fmt.Errorf("报告渲染服务响应无法解析: %w", err)
	}
	return parsed.Files, parsed.Failures, nil
}

// extractRenderError 从 FastAPI 错误体 {"detail": "..."} 中取可读原因。
func extractRenderError(body []byte) string {
	text := strings.TrimSpace(string(body))
	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		if detail, ok := obj["detail"].(string); ok && strings.TrimSpace(detail) != "" {
			return strings.TrimSpace(detail)
		}
	}
	if len(text) > 300 {
		text = text[:300]
	}
	if text == "" {
		text = "(空响应体)"
	}
	return text
}

// renderReports 把 Go 扫描得到的 Report 交给 opensca-doc sidecar 渲染 html/pdf，
// 写入 outputDir（命名与 Python ScanEngine 一致：<stem>_<fmt>.<fmt>），随后随目录一并上传。
// 任一所请求格式失败 → 返回错误（不静默缺格式，与 Python 渲染失败上抛语义一致）。
func (r *ScanRunner) renderReports(ctx context.Context, report *scan.Report, projectTarget, outputDir string, formats []string, template string) error {
	docURL := strings.TrimSpace(r.DocURL)
	if docURL == "" {
		docURL = strings.TrimSpace(os.Getenv("OPENSCA_DOC_URL"))
	}
	if docURL == "" {
		docURL = "http://opensca-doc:8000"
	}
	token := strings.TrimSpace(r.InternalToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("OPENSCA_INTERNAL_TOKEN"))
	}
	client := &reportRenderClient{DocURL: docURL, InternalToken: token, Template: template, HTTPClient: r.RenderHTTPClient}
	files, failures, err := client.render(ctx, scan.InternalReportJSON(report), formats)
	if err != nil {
		return err
	}
	if len(failures) > 0 {
		reasons := make([]string, 0, len(failures))
		for _, f := range failures {
			reasons = append(reasons, strings.ToUpper(f.Format)+": "+f.Reason)
		}
		return fmt.Errorf("报告渲染失败: %s", strings.Join(reasons, "; "))
	}
	byFormat := map[string]renderedReportFile{}
	for _, f := range files {
		byFormat[strings.ToLower(f.Format)] = f
	}
	stem := reportStem(projectTarget)
	for _, format := range formats {
		file, ok := byFormat[format]
		if !ok {
			return fmt.Errorf("报告渲染服务未返回 %s 格式", strings.ToUpper(format))
		}
		data, err := base64.StdEncoding.DecodeString(file.ContentBase64)
		if err != nil {
			return fmt.Errorf("报告渲染结果 %s base64 解码失败: %w", format, err)
		}
		name := fmt.Sprintf("%s_%s.%s", stem, format, format)
		if err := os.WriteFile(filepath.Join(outputDir, name), data, 0o644); err != nil {
			return fmt.Errorf("写入渲染报告 %s 失败: %w", name, err)
		}
	}
	return nil
}

// reportStem 对应 Python Path(project_path).stem（空时回退 "report"）。
func reportStem(projectTarget string) string {
	base := filepath.Base(projectTarget)
	if idx := strings.LastIndex(base, "."); idx > 0 {
		base = base[:idx]
	}
	if base == "" || base == "." {
		return "report"
	}
	return base
}
