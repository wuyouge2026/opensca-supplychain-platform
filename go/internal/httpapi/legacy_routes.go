package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opensca/go/internal/scan"
)

// 本文件承接从旧 Python api 迁入 Go 的高频只读业务端点（Phase 3d）：
//   - GET  /api/compliance/baselines
//   - GET  /api/compliance/controls?baseline=
//   - POST /api/compliance/check-findings
//   - GET  /api/license/spdx-ids
//   - GET  /api/intel/state
//   - GET  /api/rulehub/status
// 响应结构与 Python 实现保持一致；其余 legacy 端点（/intel/collect、/rulehub/update、
// /binary/upload、/vex/*、/api/internal/graph/* 等）继续经 Go 反代旧 api。

const maxComplianceFindings = 10000

func (s *Server) registerLegacyMigratedRoutes() {
	s.mux.Handle("GET /api/compliance/baselines", s.requireInternal(http.HandlerFunc(s.handleComplianceBaselines)))
	s.mux.Handle("GET /api/compliance/controls", s.requireInternal(http.HandlerFunc(s.handleComplianceControls)))
	s.mux.Handle("POST /api/compliance/check-findings", s.requireInternal(http.HandlerFunc(s.handleComplianceCheckFindings)))
	s.mux.Handle("GET /api/license/spdx-ids", s.requireInternal(http.HandlerFunc(s.handleSPDXIDs)))
	s.mux.Handle("GET /api/intel/state", s.requireInternal(http.HandlerFunc(s.handleIntelState)))
	s.mux.Handle("GET /api/rulehub/status", s.requireInternal(http.HandlerFunc(s.handleRulehubStatus)))
}

// ---- compliance ----

func (s *Server) handleComplianceBaselines(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, scan.ComplianceBaselinesList())
}

func (s *Server) handleComplianceControls(w http.ResponseWriter, r *http.Request) {
	controls, err := scan.ComplianceControlsList(r.URL.Query().Get("baseline"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, controls)
}

func (s *Server) handleComplianceCheckFindings(w http.ResponseWriter, r *http.Request) {
	body, err := readJSONObject(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rawFindings, _ := body["findings"].([]any)
	if len(rawFindings) > maxComplianceFindings {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("findings 数量超过上限: %d > %d", len(rawFindings), maxComplianceFindings))
		return
	}
	findings := make([]scan.Finding, 0, len(rawFindings))
	for i, raw := range rawFindings {
		item, ok := raw.(map[string]any)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("findings[%d] 必须为 JSON 对象", i))
			return
		}
		encoded, err := json.Marshal(item)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("findings[%d] 序列化失败: %v", i, err))
			return
		}
		var f scan.Finding
		if err := json.Unmarshal(encoded, &f); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("findings[%d] 格式非法: %v", i, err))
			return
		}
		findings = append(findings, f)
	}
	result, err := scan.ComplianceCheckFindings(findings, stringValue(body["baseline"]))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	result["project_name"] = stringValue(body["project_name"])
	result["scan_id"] = stringValue(body["scan_id"])
	writeJSON(w, http.StatusOK, result)
}

// ---- license / spdx-ids ----

type spdxLicenseEntry struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Deprecated bool   `json:"deprecated"`
}

type spdxLicenseList struct {
	LicenseListVersion string             `json:"licenseListVersion"`
	GeneratedFrom      string             `json:"generatedFrom"`
	Licenses           []spdxLicenseEntry `json:"licenses"`
}

func resolveSPDXListPath() string {
	candidates := []string{}
	if v := strings.TrimSpace(os.Getenv("OPENSCA_SPDX_LIST")); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(os.Getenv("OPENSCA_RULES_DIR")); v != "" {
		candidates = append(candidates, filepath.Join(v, "spdx-license-list.json"))
	}
	if v := strings.TrimSpace(os.Getenv("OPENSCA_LIBPACK_ROOT")); v != "" {
		candidates = append(candidates, filepath.Join(v, "platform", "spdx-license-list.json"), filepath.Join(v, "spdx-license-list.json"))
	}
	candidates = append(candidates, "/app/opensca_scanner/rules/spdx-license-list.json")
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func parseBoolQuery(raw string, fallback bool) bool {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return fallback
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return fallback
}

func (s *Server) handleSPDXIDs(w http.ResponseWriter, r *http.Request) {
	path := resolveSPDXListPath()
	if path == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"notice": "SPDX 许可证清单未就绪（规则目录与包内 rules/spdx-license-list.json 均缺失或损坏）：" +
				"请从 libpack 安装或重新生成，不要据此判定许可证 ID 合法性",
			"licenses": []any{},
		})
		return
	}
	raw, err := os.ReadFile(path)
	var payload spdxLicenseList
	if err == nil {
		err = json.Unmarshal(raw, &payload)
	}
	if err != nil || len(payload.Licenses) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"notice":    "SPDX 许可证清单未就绪（规则目录与包内 rules/spdx-license-list.json 均缺失或损坏）：请从 libpack 安装或重新生成，不要据此判定许可证 ID 合法性",
			"licenses":  []any{},
		})
		return
	}
	q := r.URL.Query()
	query := strings.ToLower(strings.TrimSpace(q.Get("query")))
	includeDeprecated := parseBoolQuery(q.Get("include_deprecated"), true)
	limit := 0
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 0 || n > 2000 {
			writeError(w, http.StatusBadRequest, "limit 必须为 0..2000 的整数")
			return
		}
		limit = n
	}
	filtered := make([]spdxLicenseEntry, 0, len(payload.Licenses))
	for _, item := range payload.Licenses {
		if !includeDeprecated && item.Deprecated {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(item.ID), query) && !strings.Contains(strings.ToLower(item.Name), query) {
			continue
		}
		filtered = append(filtered, item)
	}
	if limit > 0 && len(filtered) > limit {
		filtered = filtered[:limit]
	}
	licenses := make([]map[string]any, 0, len(filtered))
	for _, item := range filtered {
		licenses = append(licenses, map[string]any{
			"id":         item.ID,
			"name":       item.Name,
			"deprecated": item.Deprecated,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available":          true,
		"licenseListVersion": payload.LicenseListVersion,
		"generatedFrom":      payload.GeneratedFrom,
		"total":              len(payload.Licenses),
		"count":              len(licenses),
		"licenses":           licenses,
	})
}

// ---- intel state ----

func intelStatePath() string {
	if v := strings.TrimSpace(os.Getenv("OPENSCA_INTEL_STATE_DIR")); v != "" {
		return filepath.Join(v, "state.json")
	}
	if v := strings.TrimSpace(os.Getenv("DATA_DIR")); v != "" {
		return filepath.Join(v, "intel", "state.json")
	}
	return filepath.Join("data", "intel", "state.json")
}

func intelKnownIDsLimit() int {
	const defaultLimit = 50000
	const minLimit = 1000
	raw := strings.TrimSpace(os.Getenv("OPENSCA_INTEL_KNOWN_IDS_LIMIT"))
	if raw == "" {
		return defaultLimit
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultLimit
	}
	if n < minLimit {
		return minLimit
	}
	return n
}

func (s *Server) handleIntelState(w http.ResponseWriter, r *http.Request) {
	state := map[string]any{}
	if raw, err := os.ReadFile(intelStatePath()); err == nil {
		_ = json.Unmarshal(raw, &state)
	}
	ids := []any{}
	if list, ok := state["last_vuln_ids"].([]any); ok {
		ids = list
	}
	preview := ids
	if len(preview) > 100 {
		preview = preview[len(preview)-100:]
	}
	var lastCollect any
	if v, ok := state["last_collect_time"]; ok {
		lastCollect = v
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"last_collect_time": lastCollect,
		"known_ids_count":   len(ids),
		"known_ids_limit":   intelKnownIDsLimit(),
		"last_vuln_ids":     preview,
	})
}

// ---- rulehub status ----

func rulehubStatePath() string {
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv("OUTPUT_DIR"))
	}
	if dataDir == "" {
		dataDir = "./data"
	}
	return filepath.Join(dataDir, "rulehub", "last-update.json")
}

func rulehubUpdateState() map[string]any {
	raw, err := os.ReadFile(rulehubStatePath())
	if err != nil {
		return map[string]any{"status": "idle"}
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil || state == nil {
		return map[string]any{"status": "idle"}
	}
	if getString(state, "status") == "running" {
		started := getString(state, "started_at")
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", started, time.Local); err == nil {
			if time.Since(t) > 1800*time.Second {
				state["status"] = "interrupted"
				state["reason"] = "更新任务超时未完成（可能进程重启），可重新触发"
			}
		}
	}
	delete(state, "stdout")
	return state
}

func getString(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func getBoolEnv(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func (s *Server) handleRulehubStatus(w http.ResponseWriter, r *http.Request) {
	enabled := getBoolEnv("OPENSCA_RULEHUB_ENABLED")
	status := map[string]any{
		"enabled":          enabled,
		"hubReachable":     false,
		"channels":         []any{},
		"lastUpdate":       nil,
		"error":            "",
		"takeoverSchedule": enabled,
		"updateState":      rulehubUpdateState(),
	}
	if raw, err := os.ReadFile(rulehubStatePath()); err == nil {
		var last any
		if json.Unmarshal(raw, &last) == nil {
			status["lastUpdate"] = last
		}
	}
	url := strings.TrimRight(strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_URL")), "/")
	token := strings.TrimSpace(os.Getenv("OPENSCA_RULEHUB_TOKEN"))
	if url == "" || token == "" {
		status["error"] = "未配置 OPENSCA_RULEHUB_URL / OPENSCA_RULEHUB_TOKEN"
		writeJSON(w, http.StatusOK, status)
		return
	}
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, url+"/api/v1/channels", nil)
	if err != nil {
		status["error"] = "RuleHub 不可达: " + err.Error()
		writeJSON(w, http.StatusOK, status)
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "opensca-scanner/1.0")
	resp, err := client.Do(req)
	if err != nil {
		status["error"] = "RuleHub 不可达: " + err.Error()
		writeJSON(w, http.StatusOK, status)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if err == nil {
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		status["error"] = fmt.Sprintf("RuleHub 不可达: %v", err)
		writeJSON(w, http.StatusOK, status)
		return
	}
	var remote struct {
		Channels []map[string]any `json:"channels"`
	}
	if err := json.Unmarshal(body, &remote); err != nil {
		status["error"] = fmt.Sprintf("RuleHub 返回无法解析: %v", err)
		writeJSON(w, http.StatusOK, status)
		return
	}
	status["hubReachable"] = true

	local := map[string]map[string]any{}
	libpackRoot := strings.TrimSpace(os.Getenv("OPENSCA_LIBPACK_ROOT"))
	if libpackRoot == "" {
		libpackRoot = "/opt/opensca/libpack/current"
	}
	if raw, err := os.ReadFile(filepath.Join(libpackRoot, ".rulehub", "state.json")); err == nil {
		_ = json.Unmarshal(raw, &local)
	}
	channels := make([]map[string]any, 0, len(remote.Channels))
	for _, ch := range remote.Channels {
		name := getString(ch, "name")
		hubVersion := getString(ch, "latest_version")
		localInfo := local[name]
		localVersion := ""
		localAppliedAt := ""
		localKind := ""
		if localInfo != nil {
			localVersion = getString(localInfo, "version")
			localAppliedAt = getString(localInfo, "applied_at")
			localKind = getString(localInfo, "kind")
		}
		channels = append(channels, map[string]any{
			"name":           name,
			"kind":           ch["kind"],
			"hubVersion":     hubVersion,
			"localVersion":   localVersion,
			"localAppliedAt": localAppliedAt,
			"localKind":      localKind,
			"upToDate":       hubVersion != "" && hubVersion == localVersion,
		})
	}
	status["channels"] = channels
	writeJSON(w, http.StatusOK, status)
}
