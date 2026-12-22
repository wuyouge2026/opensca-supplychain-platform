package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"opensca/go/internal/guard"
	"opensca/go/internal/registrycfg"
	"opensca/go/internal/registryscan"
)

// registerRegistryRoutes 注册私有仓库配置管理/手动扫描/历史/状态端点。
// 旧 Python api 下线后，配置不再放进程内存，改为与 Python bridge 共享
// registry_configs.json（见 internal/registrycfg）。
func (s *Server) registerRegistryRoutes() {
	s.mux.Handle("GET /api/registries/configs", s.requireInternal(http.HandlerFunc(s.handleListRegistryConfigs)))
	s.mux.Handle("POST /api/registries/configs", s.requireInternal(http.HandlerFunc(s.handleUpsertRegistryConfig)))
	s.mux.Handle("DELETE /api/registries/configs/{config_id}", s.requireInternal(http.HandlerFunc(s.handleDeleteRegistryConfig)))
	s.mux.Handle("POST /api/registries/test-connection", s.requireInternal(http.HandlerFunc(s.handleTestRegistryConnection)))
	s.mux.Handle("POST /api/registries/{config_id}/scan", s.requireInternal(http.HandlerFunc(s.handleScanRegistry)))
	s.mux.Handle("GET /api/registries/{config_id}/history", s.requireInternal(http.HandlerFunc(s.handleRegistryHistory)))
	s.mux.Handle("GET /api/registries/{config_id}/state", s.requireInternal(http.HandlerFunc(s.handleRegistryState)))
}

func (s *Server) handleListRegistryConfigs(w http.ResponseWriter, r *http.Request) {
	list, err := s.registryConfigs.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleUpsertRegistryConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var in registrycfg.Input
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&in); err != nil {
		if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "请求体不能为空")
			return
		}
		writeError(w, http.StatusBadRequest, "请求体必须是合法 JSON: "+err.Error())
		return
	}
	id, err := s.registryConfigs.Upsert(in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "config_id": id})
}

func (s *Server) handleDeleteRegistryConfig(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("config_id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "config_id 不能为空")
		return
	}
	if _, err := s.registryConfigs.Delete(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// testConnectionInput 兼容旧 RegistryConfig 字段（未保存的表单也可测试）。
type testConnectionInput struct {
	Name         string `json:"name"`
	RegistryType string `json:"registry_type"`
	URL          string `json:"url"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	Token        string `json:"token"`
	ConfigID     string `json:"config_id"`
}

func (s *Server) handleTestRegistryConnection(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var in testConnectionInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "请求体必须是合法 JSON: "+err.Error())
		return
	}
	// 支持只传 config_id 测试已保存配置；凭据不回显。
	if strings.TrimSpace(in.URL) == "" && strings.TrimSpace(in.ConfigID) != "" {
		cfg, ok, err := s.findRegistryConfig(in.ConfigID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, "仓库配置不存在: "+in.ConfigID)
			return
		}
		in.RegistryType, in.URL = cfg.RegistryType, cfg.URL
		in.Username, in.Password, in.Token = cfg.Username, cfg.Password, cfg.Token
	}
	regType := strings.ToLower(strings.TrimSpace(in.RegistryType))
	rawURL := strings.TrimSpace(in.URL)
	if regType != "nexus" && regType != "artifactory" {
		writeError(w, http.StatusBadRequest, "registry_type 必须为 nexus 或 artifactory")
		return
	}
	if rawURL == "" {
		writeError(w, http.StatusBadRequest, "url 不能为空")
		return
	}
	if err := guard.ValidateOutboundURL(rawURL, s.cfg.AllowedOutboundHosts, "私有仓库地址"); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	base := strings.TrimRight(rawURL, "/")
	pingURL := base + "/service/rest/v1/status"
	if regType == "artifactory" {
		pingURL = base + "/artifactory/api/system/ping"
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, pingURL, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, "仓库地址非法: "+err.Error())
		return
	}
	if strings.TrimSpace(in.Token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(in.Token))
	} else if in.Username != "" || in.Password != "" {
		req.SetBasicAuth(in.Username, in.Password)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "error",
			"registry_type": regType,
			"url":           rawURL,
			"message":       err.Error(),
		})
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	status := "failed"
	if resp.StatusCode == http.StatusOK {
		status = "ok"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        status,
		"registry_type": regType,
		"url":           rawURL,
		"http_status":   resp.StatusCode,
	})
}

func validRegistryConfigID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) findRegistryConfig(id string) (registrycfg.Config, bool, error) {
	all, err := s.registryConfigs.All()
	if err != nil {
		return registrycfg.Config{}, false, err
	}
	for _, cfg := range all {
		if cfg.ID == id {
			return cfg, true, nil
		}
	}
	return registrycfg.Config{}, false, nil
}

func (s *Server) handleScanRegistry(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("config_id"))
	if !validRegistryConfigID(id) {
		writeError(w, http.StatusBadRequest, "config_id 非法")
		return
	}
	cfg, ok, err := s.findRegistryConfig(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "仓库配置不存在: "+id)
		return
	}
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "仓库配置已禁用")
		return
	}
	scanCfg := registryscan.ConfigFromEnv()
	scanCfg.ConfigID = id
	if s.leader != nil {
		lockName := "registry-scan-config:" + id
		locked, err := s.leader.TryAcquire(r.Context(), lockName, scanCfg.Timeout+30*time.Second)
		if err != nil {
			log.Printf("tasks: 获取私有仓库扫描锁失败 config=%s: %v", id, err)
			writeError(w, http.StatusServiceUnavailable, "扫描锁服务不可用，请稍后重试")
			return
		}
		if !locked {
			writeError(w, http.StatusConflict, "该私有仓库正在被其他副本扫描，请稍后重试")
			return
		}
		defer func() {
			relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer relCancel()
			s.leader.Release(relCtx, lockName)
		}()
	}
	ctx, cancel := context.WithTimeout(r.Context(), scanCfg.Timeout+10*time.Second)
	defer cancel()
	results, err := registryscan.Run(ctx, scanCfg)
	if err != nil {
		switch {
		case errors.Is(err, registryscan.ErrAlreadyRunning):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, context.DeadlineExceeded):
			writeError(w, http.StatusGatewayTimeout, err.Error())
		default:
			writeError(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	if len(results) == 0 {
		writeError(w, http.StatusBadGateway, "私有仓库扫描未返回结果")
		return
	}
	first, _ := results[0].(map[string]any)
	if status, _ := first["status"].(string); status == "error" {
		msg, _ := first["error"].(string)
		if msg == "" {
			msg = "私有仓库扫描失败"
		}
		writeError(w, http.StatusBadGateway, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "config_id": id, "result": first})
}

func (s *Server) handleRegistryHistory(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("config_id"))
	if !validRegistryConfigID(id) {
		writeError(w, http.StatusBadRequest, "config_id 非法")
		return
	}
	entries, err := registrycfg.ReadHistory(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取扫描历史失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleRegistryState(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("config_id"))
	if !validRegistryConfigID(id) {
		writeError(w, http.StatusBadRequest, "config_id 非法")
		return
	}
	state := map[string]any{
		"config_id":      id,
		"last_scan_time": nil,
		"total_scanned":  0,
	}
	raw, err := os.ReadFile(registrycfg.StatePath(id))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusInternalServerError, "读取仓库状态失败: "+err.Error())
			return
		}
	} else if len(strings.TrimSpace(string(raw))) > 0 {
		var parsed map[string]any
		if json.Unmarshal(raw, &parsed) == nil {
			if v, ok := parsed["last_scan_time"]; ok {
				state["last_scan_time"] = v
			}
			if v, ok := parsed["total_scanned"]; ok {
				state["total_scanned"] = v
			}
		}
	}
	writeJSON(w, http.StatusOK, state)
}
