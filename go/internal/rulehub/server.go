package rulehub

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// API 前缀（与 Python 版一致）。
const apiPrefix = "/api/v1"

// Server 是 RuleHub HTTP 服务。
type Server struct {
	cfg       Config
	store     *Store
	publisher *Publisher
	tokens    *TokenRegistry
	mux       *http.ServeMux
}

// NewServer 构造服务：首次启动 seed 默认通道并回收遗留 running 任务。
func NewServer(cfg Config, store *Store, tokens *TokenRegistry) (*Server, error) {
	if err := cfg.EnsureDirs(); err != nil {
		return nil, err
	}
	s := &Server{
		cfg:       cfg,
		store:     store,
		publisher: NewPublisher(store, cfg),
		tokens:    tokens,
		mux:       http.NewServeMux(),
	}
	if err := s.seedDefaultChannels(); err != nil {
		return nil, err
	}
	if _, err := store.ReapRunningJobs(); err != nil {
		return nil, err
	}
	s.registerRoutes()
	return s, nil
}

// Handler 返回根 http.Handler。
func (s *Server) Handler() http.Handler { return s.mux }

// Store 暴露存储（测试/运维）。
func (s *Server) Store() *Store { return s.store }

func defaultChannels() []struct {
	Name        string
	Kind        string
	Upstream    map[string]any
	Description string
} {
	return []struct {
		Name        string
		Kind        string
		Upstream    map[string]any
		Description string
	}{
		{"platform", "sync", map[string]any{
			"type": "platform", "sources": []string{"eol", "license", "malicious", "kev", "epss"},
		}, "平台自有规则：cn_vuln_db / malicious_packages / license_db / eol-db / kev / epss 等（libpack platform/）"},
		{"trivy-db", "upload", map[string]any{}, "Trivy 漏洞库 trivy.db（libpack trivy/，离线制作后上传）"},
		{"osv", "sync", map[string]any{"type": "osv", "ecosystems": []string{}},
			"OSV-Scanner 离线漏洞库（libpack osv/）；需配置 ecosystems，注意 npm/PyPI 等大生态 zip 体积 GB 级"},
		{"semgrep-rules", "sync", map[string]any{
			"type": "github-tarball", "url": "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/refs/heads/develop",
			"strip_components": 1,
		}, "Semgrep SAST 规则（libpack semgrep/rules/）"},
		{"license-snapshot", "upload", map[string]any{}, "许可证快照 license-snapshot.json（libpack 根目录）"},
		{"models", "upload", map[string]any{}, "NLP / AI 特征模型（libpack models/）"},
	}
}

func (s *Server) seedDefaultChannels() error {
	existing, err := s.store.ListChannels()
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return nil
	}
	for _, ch := range defaultChannels() {
		raw, _ := json.Marshal(ch.Upstream)
		if _, err := s.store.CreateChannel(ch.Name, ch.Kind, string(raw), ch.Description); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) registerRoutes() {
	v1 := apiPrefix
	s.mux.HandleFunc("GET "+v1+"/health", s.handleHealth)
	s.mux.Handle("GET "+v1+"/channels", s.wrap(RoleReader, s.handleListChannels))
	s.mux.Handle("POST "+v1+"/channels", s.wrap(RoleAdmin, s.handleCreateChannel))
	s.mux.Handle("PATCH "+v1+"/channels/{name}", s.wrap(RoleAdmin, s.handleUpdateChannel))
	s.mux.Handle("DELETE "+v1+"/channels/{name}", s.wrap(RoleAdmin, s.handleDeleteChannel))
	s.mux.Handle("GET "+v1+"/channels/{name}/versions", s.wrap(RoleReader, s.handleListVersions))
	s.mux.Handle("GET "+v1+"/channels/{name}/latest", s.wrap(RoleReader, s.handleLatest))
	s.mux.Handle("GET "+v1+"/channels/{name}/manifest", s.wrap(RoleReader, s.handleManifest))
	s.mux.Handle("GET "+v1+"/channels/{name}/packages", s.wrap(RoleReader, s.handlePackages))
	s.mux.Handle("GET "+v1+"/channels/{name}/download", s.wrap(RoleReader, s.handleDownload))
	s.mux.Handle("POST "+v1+"/channels/{name}/upload", s.wrap(RoleAdmin, s.handleUpload))
	s.mux.Handle("POST "+v1+"/channels/{name}/sync", s.wrap(RoleAdmin, s.handleSync))
	s.mux.Handle("GET "+v1+"/jobs", s.wrap(RoleReader, s.handleListJobs))
	s.mux.Handle("GET "+v1+"/jobs/{id}", s.wrap(RoleReader, s.handleGetJob))
	s.mux.Handle("GET "+v1+"/auth/whoami", s.wrap(RoleReader, s.handleWhoami))
	s.mux.HandleFunc("GET /admin", s.handleAdmin)
}

func (s *Server) wrap(minRole string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := s.tokens.Authenticate(BearerToken(r.Header.Get("Authorization")))
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "缺少或无效的 Bearer Token"})
			return
		}
		if minRole == RoleAdmin && identity.Role != RoleAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"detail": "该操作需要 admin Token"})
			return
		}
		next(w, r)
	})
}

// ── health / admin ───────────────────────────────────────────

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "rulehub", "version": s.cfg.Version})
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>RuleHub</title></head>"+
		"<body><h1>RuleHub (Go)</h1><p>API: /api/v1/channels.json … 完整管理页待 Phase 1b 迁移。</p></body></html>")
}

// ── channels ─────────────────────────────────────────────────

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := s.store.ListChannels()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *Server) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	body, err := readJSONObject(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(strOf(body["name"]))
	if err := ValidateName(name, "通道名"); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, found, err := s.store.GetChannel(name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if found {
		writeError(w, http.StatusConflict, "通道已存在: "+name)
		return
	}
	kind := strOf(body["kind"])
	if kind == "" {
		kind = "upload"
	}
	if kind != "upload" && kind != "sync" {
		writeError(w, http.StatusBadRequest, "kind 仅支持 upload / sync")
		return
	}
	upstream := map[string]any{}
	if raw, ok := body["upstream"]; ok && raw != nil {
		if m, ok := raw.(map[string]any); ok {
			upstream = m
		} else if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
			// 兼容传入 JSON 字符串
			_ = json.Unmarshal([]byte(s), &upstream)
		}
	}
	rawUpstream, _ := json.Marshal(upstream)
	if _, err := s.store.CreateChannel(name, kind, string(rawUpstream), strOf(body["description"])); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if kind == "sync" && truthy(body["publish_initial"]) {
		staging := filepath.Join(s.cfg.TmpDir(), "init-"+name)
		if err := os.MkdirAll(staging, 0o755); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, pubErr := s.publisher.PublishFromDir(name, staging, "初始空版本", "", false)
		_ = os.RemoveAll(staging)
		if pubErr != nil {
			writeError(w, http.StatusInternalServerError, pubErr.Error())
			return
		}
	}
	ch, _, err := s.store.GetChannel(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": ch})
}

func (s *Server) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ch, found, err := s.store.GetChannel(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "通道不存在: "+name)
		return
	}
	body, err := readJSONObject(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if raw, ok := body["upstream"]; ok {
		upstream, isObj := raw.(map[string]any)
		if isObj && len(upstream) > 0 && ch.Kind != "sync" {
			writeError(w, http.StatusBadRequest, "upload 型通道不使用 upstream")
			return
		}
		if !isObj {
			writeError(w, http.StatusBadRequest, "upstream 必须是 JSON 对象")
			return
		}
		encoded, _ := json.Marshal(upstream)
		if err := s.store.UpdateChannelUpstream(name, string(encoded)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if raw, ok := body["description"]; ok {
		if err := s.store.UpdateChannelDescription(name, strOf(raw)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	ch, _, err = s.store.GetChannel(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": ch})
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := ValidateName(name, "通道名"); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	deleted, err := s.store.DeleteChannel(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeError(w, http.StatusNotFound, "通道不存在: "+name)
		return
	}
	_ = os.RemoveAll(s.publisher.ChannelDir(name))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": name})
}

func (s *Server) requireChannel(w http.ResponseWriter, name string) (Channel, bool) {
	ch, found, err := s.store.GetChannel(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return Channel{}, false
	}
	if !found {
		writeError(w, http.StatusNotFound, "通道不存在: "+name)
		return Channel{}, false
	}
	return ch, true
}

// ── versions / manifest / packages / download ────────────────

func (s *Server) handleListVersions(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.requireChannel(w, name); !ok {
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	versions, err := s.store.ListVersions(name, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": name, "versions": versions})
}

func (s *Server) resolveVersion(w http.ResponseWriter, name, version string) (string, bool) {
	if version == "" {
		latest, err := s.store.LatestVersion(name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return "", false
		}
		version = latest
	}
	detail, found, err := s.store.GetVersion(name, version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return "", false
	}
	if !found {
		msg := fmt.Sprintf("版本不存在: %s@%s", name, version)
		if version == "" {
			msg = "通道尚无版本: " + name
		}
		writeError(w, http.StatusNotFound, msg)
		return "", false
	}
	_ = detail
	return version, true
}

func (s *Server) handleLatest(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.requireChannel(w, name); !ok {
		return
	}
	version, err := s.store.LatestVersion(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if version == "" {
		writeError(w, http.StatusNotFound, "通道尚无版本: "+name)
		return
	}
	detail, found, err := s.store.GetVersion(name, version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "版本不存在: "+name+"@"+version)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": name, "version": version, "detail": detail})
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.requireChannel(w, name); !ok {
		return
	}
	version, ok := s.resolveVersion(w, name, r.URL.Query().Get("version"))
	if !ok {
		return
	}
	detail, _, _ := s.store.GetVersion(name, version)
	writeJSON(w, http.StatusOK, map[string]any{
		"channel": name, "version": version, "manifest": detail["manifest"],
	})
}

func (s *Server) handlePackages(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.requireChannel(w, name); !ok {
		return
	}
	q := r.URL.Query()
	version, ok := s.resolveVersion(w, name, q.Get("version"))
	if !ok {
		return
	}
	kind := q.Get("kind")
	if kind == "" {
		kind = "full"
	}
	if kind != "full" && kind != "incremental" {
		writeError(w, http.StatusBadRequest, "kind 仅支持 full / incremental")
		return
	}
	out := []map[string]any{}
	if kind == "full" {
		if pkg, found, err := s.store.GetPackage(name, version, "full", ""); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		} else if found {
			out = append(out, map[string]any{
				"kind": "full", "base_version": "", "filename": pkg.Filename,
				"sha256": pkg.SHA256, "size": pkg.Size,
			})
		}
	}
	if kind == "incremental" {
		since := q.Get("since")
		if since == "" {
			writeError(w, http.StatusBadRequest, "增量包需提供 since 基准版本")
			return
		}
		incr, err := s.publisher.GetIncremental(name, version, since)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		out = append(out, map[string]any{
			"kind": "incremental", "base_version": since,
			"filename": incr["filename"], "sha256": incr["sha256"], "size": incr["size"],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": name, "version": version, "packages": out})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.requireChannel(w, name); !ok {
		return
	}
	q := r.URL.Query()
	version, ok := s.resolveVersion(w, name, q.Get("version"))
	if !ok {
		return
	}
	kind := q.Get("kind")
	if kind == "" {
		kind = "full"
	}
	var filename, sha string
	switch kind {
	case "full":
		pkg, found, err := s.store.GetPackage(name, version, "full", "")
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "该版本无全量包")
			return
		}
		filename, sha = pkg.Filename, pkg.SHA256
	case "incremental":
		since := q.Get("since")
		if since == "" {
			writeError(w, http.StatusBadRequest, "增量包需提供 since 基准版本")
			return
		}
		incr, err := s.publisher.GetIncremental(name, version, since)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		filename, sha = strOf(incr["filename"]), strOf(incr["sha256"])
	default:
		writeError(w, http.StatusBadRequest, "kind 仅支持 full / incremental")
		return
	}
	path, err := s.publisher.PackagePath(name, filename)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(path)))
	w.Header().Set("X-Package-Sha256", sha)
	w.Header().Set("X-Channel-Version", version)
	_, _ = io.Copy(w, f)
}

// ── upload ───────────────────────────────────────────────────

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, found, err := s.store.GetChannel(name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !found {
		if err := ValidateName(name, "通道名"); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, err := s.store.CreateChannel(name, "upload", "{}", "由上传自动创建"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	stamp := time.Now().UnixMilli()
	tmpUpload := filepath.Join(s.cfg.TmpDir(), fmt.Sprintf("upload-file-%s-%d.bin", name, stamp))
	limit := int64(s.cfg.MaxUploadMB) * 1024 * 1024
	originalName, total, err := s.receiveUploadFile(r, tmpUpload, limit)
	if err != nil {
		_ = os.Remove(tmpUpload)
		writeError(w, uploadStatusCode(err), err.Error())
		return
	}
	defer os.Remove(tmpUpload)
	if total == 0 {
		writeError(w, http.StatusBadRequest, "上传包为空")
		return
	}
	staging := filepath.Join(s.cfg.TmpDir(), fmt.Sprintf("upload-%s-%d", name, stamp))
	if err := os.MkdirAll(staging, 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(staging)
	if err := extractArchive(tmpUpload, originalName, staging); err != nil {
		writeError(w, statusForExtractError(err), err.Error())
		return
	}
	if isEmptyDir(staging) {
		writeError(w, http.StatusBadRequest, "上传包为空")
		return
	}
	result, err := s.publisher.PublishFromDir(name, staging, r.URL.Query().Get("notes"), r.URL.Query().Get("version"), false)
	if err != nil {
		if strings.Contains(err.Error(), "版本已存在") {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

type uploadError struct {
	status int
	msg    string
}

func (e *uploadError) Error() string { return e.msg }
func uploadStatusCode(err error) int {
	if ue, ok := err.(*uploadError); ok {
		return ue.status
	}
	return http.StatusBadRequest
}
func statusForExtractError(err error) int {
	return http.StatusBadRequest
}

// receiveUploadFile 流式接收 multipart 的 file 字段到 tmpPath（不整体读入内存）。
func (s *Server) receiveUploadFile(r *http.Request, tmpPath string, limit int64) (string, int64, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		return "", 0, &uploadError{http.StatusBadRequest, "仅支持 multipart/form-data 上传"}
	}
	originalName := ""
	var total int64
	var written bool
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, &uploadError{http.StatusBadRequest, "multipart 读取失败: " + err.Error()}
		}
		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}
		originalName = part.FileName()
		out, err := os.Create(tmpPath)
		if err != nil {
			_ = part.Close()
			return "", 0, err
		}
		buf := make([]byte, 8<<20)
		for {
			n, readErr := part.Read(buf)
			if n > 0 {
				total += int64(n)
				if total > limit {
					_ = out.Close()
					_ = part.Close()
					return "", 0, &uploadError{http.StatusRequestEntityTooLarge,
						fmt.Sprintf("上传超过大小上限 %dMB", s.cfg.MaxUploadMB)}
				}
				if _, werr := out.Write(buf[:n]); werr != nil {
					_ = out.Close()
					_ = part.Close()
					return "", 0, werr
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				_ = out.Close()
				_ = part.Close()
				return "", 0, &uploadError{http.StatusBadRequest, "上传读取失败: " + readErr.Error()}
			}
		}
		if cerr := out.Close(); cerr != nil {
			return "", 0, cerr
		}
		written = true
		_ = part.Close()
		break
	}
	if !written {
		return "", 0, &uploadError{http.StatusBadRequest, "缺少上传文件字段 file"}
	}
	return originalName, total, nil
}

func extractArchive(archivePath, originalName, destDir string) error {
	lower := strings.ToLower(originalName)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		f, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("压缩包损坏: %v", err)
		}
		defer gz.Close()
		return extractTar(gz, destDir)
	case strings.HasSuffix(lower, ".tar"):
		f, err := os.Open(archivePath)
		if err != nil {
			return err
		}
		defer f.Close()
		return extractTar(f, destDir)
	case strings.HasSuffix(lower, ".zip"):
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			return fmt.Errorf("压缩包损坏: %v", err)
		}
		defer zr.Close()
		for _, member := range zr.File {
			name := member.Name
			if err := validateArchivePath(name); err != nil {
				return err
			}
			if strings.HasSuffix(name, "/") || member.FileInfo().IsDir() {
				continue
			}
			target := filepath.Join(destDir, filepath.FromSlash(strings.ReplaceAll(name, "\\", "/")))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			rc, err := member.Open()
			if err != nil {
				return fmt.Errorf("压缩包损坏: %v", err)
			}
			out, err := os.Create(target)
			if err != nil {
				_ = rc.Close()
				return err
			}
			_, copyErr := io.Copy(out, rc)
			_ = out.Close()
			_ = rc.Close()
			if copyErr != nil {
				return fmt.Errorf("压缩包损坏: %v", copyErr)
			}
		}
		return nil
	default:
		return fmt.Errorf("仅支持 .tar.gz / .tgz / .tar / .zip 包")
	}
}

func extractTar(reader io.Reader, destDir string) error {
	tr := tar.NewReader(reader)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("压缩包损坏: %v", err)
		}
		if err := validateArchivePath(hdr.Name); err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue // 只解普通文件；目录/链接/设备等忽略
		}
		target := filepath.Join(destDir, filepath.FromSlash(strings.ReplaceAll(hdr.Name, "\\", "/")))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, tr)
		_ = out.Close()
		if copyErr != nil {
			return fmt.Errorf("压缩包损坏: %v", copyErr)
		}
	}
}

func validateArchivePath(name string) error {
	if name == "" {
		return nil
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return fmt.Errorf("包内路径非法: %s", name)
	}
	normalized := strings.ReplaceAll(name, "\\", "/")
	for _, part := range strings.Split(normalized, "/") {
		if part == ".." {
			return fmt.Errorf("包内路径非法: %s", name)
		}
	}
	return nil
}

func isEmptyDir(dir string) bool {
	hasFile := false
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			hasFile = true
			return io.EOF
		}
		return nil
	})
	return !hasFile
}

// ── sync / jobs / whoami ─────────────────────────────────────

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ch, ok := s.requireChannel(w, name)
	if !ok {
		return
	}
	if ch.Kind != "sync" {
		writeError(w, http.StatusBadRequest, "该通道为 upload 型，无同步源")
		return
	}
	if running, found, err := s.store.RunningJob(name, s.cfg.JobStaleSeconds); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if found {
		writeError(w, http.StatusConflict,
			fmt.Sprintf("该通道已有同步任务在运行(#%d)，请等待完成或查询 /api/v1/jobs/%d", running.ID, running.ID))
		return
	}
	jobID, err := s.store.CreateJob(name, "sync")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	go s.runSyncJob(name, jobID)
	writeJSON(w, http.StatusOK, map[string]any{"job_id": jobID, "channel": name, "executor": "thread"})
}

// runSyncJob 执行一次通道同步并发布新版本（merge 语义保留非受管文件）。
func (s *Server) runSyncJob(channel string, jobID int64) {
	staging := filepath.Join(s.cfg.TmpDir(), fmt.Sprintf("sync-%s-%d", channel, jobID))
	defer os.RemoveAll(staging)
	ch, found, err := s.store.GetChannel(channel)
	if err != nil || !found {
		_ = s.store.FinishJob(jobID, "failed", "通道不存在: "+channel)
		return
	}
	upstream := map[string]any{}
	if raw := strings.TrimSpace(ch.Upstream); raw != "" {
		if err := json.Unmarshal([]byte(raw), &upstream); err != nil {
			_ = s.store.FinishJob(jobID, "failed", "upstream 配置非法: "+err.Error())
			return
		}
	}
	if err := os.MkdirAll(staging, 0o755); err != nil {
		_ = s.store.FinishJob(jobID, "failed", err.Error())
		return
	}
	timeout := time.Duration(s.cfg.SyncTimeout) * time.Second
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	maxBytes := int64(s.cfg.MaxDownloadMB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = 2048 * 1024 * 1024
	}
	syncCfg := SyncConfig{
		HTTPTimeout:      timeout,
		MaxDownloadBytes: maxBytes,
		CacheDir:         s.cfg.HTTPCacheDir(),
		RetryDelay:       2 * time.Second,
		Attempts:         3,
	}
	res, err := RunSync(context.Background(), upstream, staging, syncCfg)
	if err != nil {
		_ = s.store.FinishJob(jobID, "failed", err.Error())
		return
	}
	if len(res.Written) == 0 {
		_ = s.store.FinishJob(jobID, "failed", fmt.Sprintf("未拉取到任何文件; 失败明细: %v", res.Failed))
		return
	}
	pub, err := s.publisher.PublishFromDir(channel, staging,
		"sync@"+time.Now().Format("2006-01-02 15:04"), "", true)
	if err != nil {
		_ = s.store.FinishJob(jobID, "failed", err.Error())
		return
	}
	detail := fmt.Sprintf("拉取 %d 个文件, 版本=%v, 新建=%v, 子源失败=%v",
		len(res.Written), pub["version"], pub["created"], res.Failed)
	status := "done"
	if len(res.Failed) > 0 {
		status = "done_with_errors"
	}
	_ = s.store.FinishJob(jobID, status, detail)
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 20
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	jobs, err := s.store.ListJobs(q.Get("channel"), limit, s.cfg.JobStaleSeconds)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}
	job, found, err := s.store.GetJob(id, s.cfg.JobStaleSeconds)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.tokens.Authenticate(BearerToken(r.Header.Get("Authorization")))
	if !ok {
		writeError(w, http.StatusUnauthorized, "缺少或无效的 Bearer Token")
		return
	}
	writeJSON(w, http.StatusOK, identity)
}

// ── helpers ──────────────────────────────────────────────────

func readJSONObject(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	var body map[string]any
	if err := dec.Decode(&body); err != nil || body == nil {
		return nil, fmt.Errorf("请求体必须为 JSON 对象")
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]any{"detail": detail})
}

func strOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t != ""
	case json.Number:
		return t.String() != "0"
	case float64:
		return t != 0
	default:
		return false
	}
}
