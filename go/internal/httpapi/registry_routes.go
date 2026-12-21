package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"opensca/go/internal/registrycfg"
)

// registerRegistryRoutes 注册私有仓库配置管理端点（Phase 3o）。
// 旧 Python api 下线后，配置不再放进程内存，改为与 Python bridge 共享
// registry_configs.json（见 internal/registrycfg）。
func (s *Server) registerRegistryRoutes() {
	s.mux.Handle("GET /api/registries/configs", s.requireInternal(http.HandlerFunc(s.handleListRegistryConfigs)))
	s.mux.Handle("POST /api/registries/configs", s.requireInternal(http.HandlerFunc(s.handleUpsertRegistryConfig)))
	s.mux.Handle("DELETE /api/registries/configs/{config_id}", s.requireInternal(http.HandlerFunc(s.handleDeleteRegistryConfig)))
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
