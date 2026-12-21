package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"opensca/go/internal/intelcollect"
	"opensca/go/internal/rulehubupdate"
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

// 合规 check-findings 允许最多 10000 条原始 finding（可能超过全局 8MB 请求体上限），
// 单独放宽到 64MB，避免大项目历史 finding 被 HTTP 层提前拒绝。
const maxComplianceRequestBody = 64 << 20

func (s *Server) registerLegacyMigratedRoutes() {
	s.mux.Handle("GET /api/compliance/baselines", s.requireInternal(http.HandlerFunc(s.handleComplianceBaselines)))
	s.mux.Handle("GET /api/compliance/controls", s.requireInternal(http.HandlerFunc(s.handleComplianceControls)))
	s.mux.Handle("POST /api/compliance/check-findings", s.requireInternal(http.HandlerFunc(s.handleComplianceCheckFindings)))
	s.mux.Handle("GET /api/license/spdx-ids", s.requireInternal(http.HandlerFunc(s.handleSPDXIDs)))
	s.mux.Handle("GET /api/intel/state", s.requireInternal(http.HandlerFunc(s.handleIntelState)))
	s.mux.Handle("GET /api/intel/sources", s.requireInternal(http.HandlerFunc(s.handleIntelSources)))
	s.mux.Handle("POST /api/intel/sources", s.requireInternal(http.HandlerFunc(s.handleIntelSources)))
	s.mux.Handle("GET /api/rulehub/status", s.requireInternal(http.HandlerFunc(s.handleRulehubStatus)))
	s.mux.Handle("POST /api/internal/graph/supply-chain", s.requireInternal(http.HandlerFunc(s.handleSupplyChainGraph)))
	s.mux.Handle("GET /api/internal/scanner/legacy-usage", s.requireInternal(http.HandlerFunc(s.handleLegacyUsage)))
	s.mux.Handle("POST /api/rulehub/update", s.requireInternal(http.HandlerFunc(s.handleRulehubUpdate)))
	s.mux.Handle("POST /api/intel/collect", s.requireInternal(http.HandlerFunc(s.handleIntelCollect)))
}

// recordLegacyUsage 记录 legacy 反代请求（method + path，不含 query），用于按使用频率排序迁移。
func (s *Server) recordLegacyUsage(method, path string) {
	key := method + " " + path
	s.legacyUsageMu.Lock()
	s.legacyUsage[key]++
	s.legacyUsageMu.Unlock()
}

func (s *Server) handleLegacyUsage(w http.ResponseWriter, r *http.Request) {
	s.legacyUsageMu.Lock()
	entries := make([]map[string]any, 0, len(s.legacyUsage))
	for key, count := range s.legacyUsage {
		method, path, _ := strings.Cut(key, " ")
		entries = append(entries, map[string]any{"method": method, "path": path, "count": count})
	}
	s.legacyUsageMu.Unlock()
	sort.Slice(entries, func(i, j int) bool {
		ci, cj := entries[i]["count"].(int64), entries[j]["count"].(int64)
		if ci != cj {
			return ci > cj
		}
		return entries[i]["path"].(string) < entries[j]["path"].(string)
	})
	writeJSON(w, http.StatusOK, map[string]any{"usage": entries})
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
	body, err := readJSONObjectWithLimit(w, r, maxComplianceRequestBody)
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

// intelSourceDef 对齐 Python VULN_SOURCES（顺序即响应顺序）。
type intelSourceDef struct {
	id, name, baseURL, urlEnv, role, note string
	enabledStatic                         bool
}

var intelSourceDefs = []intelSourceDef{
	{"nvd", "NVD", "https://services.nvd.nist.gov/rest/json/cves/2.0", "", "collect", "", true},
	{"github", "GitHub Advisory", "https://api.github.com/advisories", "", "collect", "", true},
	{"osv", "OSV", "https://api.osv.dev/v1/query", "", "query", "", true},
	{"epss", "EPSS (FIRST)", "https://api.first.org/data/v1/epss", "", "enrich", "", true},
	{"kev", "CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "", "enrich", "", true},
	{"cnnvd", "CNNVD（中国国家信息安全漏洞库）", "https://www.cnnvd.org.cn/", "CNNVD_API_URL", "collect", "官网未开放免费公开 API；向 CNNVD 申请数据服务或配置内部镜像后填 CNNVD_API_URL（可选 CNNVD_API_TOKEN）即启用", false},
	{"cnvd", "CNVD（国家信息安全漏洞共享平台）", "https://www.cnvd.org.cn/", "CNVD_API_URL", "collect", "官网有反爬保护且无公开 API；申请授权或配置内部镜像后填 CNVD_API_URL（可选 CNVD_API_TOKEN）即启用", false},
}

func (s *Server) handleIntelSources(w http.ResponseWriter, r *http.Request) {
	sources := make([]map[string]any, 0, len(intelSourceDefs))
	for _, src := range intelSourceDefs {
		configured := src.urlEnv != "" && strings.TrimSpace(os.Getenv(src.urlEnv)) != ""
		sources = append(sources, map[string]any{
			"id":         src.id,
			"name":       src.name,
			"enabled":    src.enabledStatic || configured,
			"configured": configured,
			"role":       src.role,
			"url_env":    src.urlEnv,
			"base_url":   src.baseURL,
			"note":       src.note,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources})
}

// ---- intel collect（Phase 3j：Go 入口/调度 + Python 桥接） ----

func (s *Server) handleIntelCollect(w http.ResponseWriter, r *http.Request) {
	result, err := intelcollect.Run(r.Context(), intelcollect.ConfigFromEnv())
	if errors.Is(err, intelcollect.ErrAlreadyRunning) {
		writeError(w, http.StatusConflict, "已有情报采集任务在运行，请稍候")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// ---- rulehub update ----

func (s *Server) handleRulehubUpdate(w http.ResponseWriter, r *http.Request) {
	chans := []string{}
	force := parseBoolQuery(r.URL.Query().Get("force"), false)
	if raw := strings.TrimSpace(r.URL.Query().Get("channels")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if v := strings.TrimSpace(part); v != "" {
				chans = append(chans, v)
			}
		}
	}
	if r.Body != nil {
		var body map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody)).Decode(&body); err == nil && body != nil {
			switch v := body["channels"].(type) {
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						chans = append(chans, strings.TrimSpace(s))
					}
				}
			case string:
				for _, part := range strings.Split(v, ",") {
					if s := strings.TrimSpace(part); s != "" {
						chans = append(chans, s)
					}
				}
			}
			if f, ok := body["force"].(bool); ok {
				force = force || f
			}
		}
	}
	result, err := rulehubupdate.Trigger(rulehubupdate.ConfigFromEnv(), chans, force)
	if errors.Is(err, rulehubupdate.ErrAlreadyRunning) {
		writeError(w, http.StatusConflict, "已有更新任务在运行，请稍候")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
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
