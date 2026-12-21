package rulehub

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ClientVersion 是 rulehub-client 版本（写入 User-Agent）。
const ClientVersion = "1.0.0"

// 通道 → libpack 子目录映射（与 opensca_scanner.core.runtime_mode 约定一致）。
var channelTargets = map[string]string{
	"platform":         "platform",
	"trivy-db":         "trivy",
	"osv":              "osv",
	"semgrep-rules":    "semgrep/rules",
	"models":           "models",
	"license-snapshot": ".",
}

// TargetForChannel 返回通道对应的 libpack 相对目录（POSIX 风格；自定义通道 channels/{name}）。
func TargetForChannel(channel string) string {
	if v, ok := channelTargets[channel]; ok {
		return v
	}
	return "channels/" + channel
}

// IsFileChannel 判断是否文件型通道（逐文件覆盖到 libpack 根，不做整目录替换）。
func IsFileChannel(channel string) bool { return channel == "license-snapshot" }

// NoVersionError 表示通道在服务端尚无版本（新装环境常态，不算失败）。
type NoVersionError struct{ Channel string }

func (e *NoVersionError) Error() string {
	return fmt.Sprintf("通道 %s 在 RuleHub 尚无版本", e.Channel)
}

// UpdateError 表示客户端更新失败。
type UpdateError struct{ Msg string }

func (e *UpdateError) Error() string { return e.Msg }

func updateErrf(format string, args ...any) error {
	return &UpdateError{Msg: fmt.Sprintf(format, args...)}
}

// HubClient 是 RuleHub HTTP 客户端。
type HubClient struct {
	baseURL    string
	token      string
	client     *http.Client
	retryDelay time.Duration
	attempts   int
}

// NewHubClient 构造客户端（默认超时 300s、重试 3 次、退避 2s）。
func NewHubClient(hubURL, token string) *HubClient {
	return &HubClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(hubURL), "/"),
		token:      strings.TrimSpace(token),
		client:     &http.Client{Timeout: 300 * time.Second},
		retryDelay: 2 * time.Second,
		attempts:   3,
	}
}

func (h *HubClient) newRequest(method, path string) (*http.Request, error) {
	req, err := http.NewRequest(method, h.baseURL+"/api/v1"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("User-Agent", "rulehub-client/"+ClientVersion)
	return req, nil
}

type httpStatusError struct {
	Code   int
	Detail string
}

func (e *httpStatusError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Code, e.Detail)
	}
	return fmt.Sprintf("HTTP %d", e.Code)
}

func (h *HubClient) doJSON(method, path string) (map[string]any, error) {
	req, err := h.newRequest(method, path)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt < h.attempts; attempt++ {
		resp, err := h.client.Do(req.Clone(req.Context()))
		if err != nil {
			lastErr = err
			if attempt+1 < h.attempts {
				time.Sleep(h.retryDelay * time.Duration(attempt+1))
			}
			continue
		}
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode >= 400 {
			detail := ""
			var body map[string]any
			if json.Unmarshal(raw, &body) == nil {
				detail = toStr(body["detail"])
			}
			return nil, &httpStatusError{Code: resp.StatusCode, Detail: detail}
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("响应不是合法 JSON: %w", err)
		}
		return out, nil
	}
	return nil, updateErrf("请求 RuleHub 失败: %v", lastErr)
}

// Health 查询服务健康状态。
func (h *HubClient) Health() (map[string]any, error) { return h.doJSON(http.MethodGet, "/health") }

// ListChannels 返回通道列表（含 latest_version / version_count）。
func (h *HubClient) ListChannels() ([]map[string]any, error) {
	body, err := h.doJSON(http.MethodGet, "/channels")
	if err != nil {
		return nil, err
	}
	return toMapSlice(body["channels"]), nil
}

// Latest 返回通道最新版本号与 detail。
func (h *HubClient) Latest(channel string) (string, map[string]any, error) {
	body, err := h.doJSON(http.MethodGet, "/channels/"+url.PathEscape(channel)+"/latest")
	if err != nil {
		var se *httpStatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound && strings.Contains(se.Detail, "尚无版本") {
			return "", nil, &NoVersionError{Channel: channel}
		}
		return "", nil, err
	}
	version := toStr(body["version"])
	detail, _ := body["detail"].(map[string]any)
	return version, detail, nil
}

// Packages 查询版本更新包（kind=full|incremental；incremental 需 since）。
func (h *HubClient) Packages(channel, version, kind, since string) ([]map[string]any, error) {
	q := url.Values{}
	if version != "" {
		q.Set("version", version)
	}
	if kind != "" {
		q.Set("kind", kind)
	}
	if since != "" {
		q.Set("since", since)
	}
	path := "/channels/" + url.PathEscape(channel) + "/packages?"
	if enc := q.Encode(); enc != "" {
		path += enc
	}
	body, err := h.doJSON(http.MethodGet, path)
	if err != nil {
		return nil, err
	}
	return toMapSlice(body["packages"]), nil
}

// DownloadToFile 流式下载更新包到 dest 并校验 X-Package-Sha256。
func (h *HubClient) DownloadToFile(channel, version, kind, dest, since string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	q := url.Values{}
	q.Set("version", version)
	q.Set("kind", kind)
	if since != "" {
		q.Set("since", since)
	}
	downloadURL := h.baseURL + "/api/v1/channels/" + url.PathEscape(channel) + "/download?" + q.Encode()
	part := dest + ".part"
	var lastErr error
	for attempt := 0; attempt < h.attempts; attempt++ {
		// 每轮重试重置哈希/计数：上一轮中断前已读入的字节不得混入校验值。
		hasher := sha256.New()
		total := 0
		req, err := http.NewRequest(http.MethodGet, downloadURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+h.token)
		req.Header.Set("User-Agent", "rulehub-client/"+ClientVersion)
		resp, err := h.client.Do(req)
		if err != nil {
			lastErr = err
			if attempt+1 < h.attempts {
				time.Sleep(h.retryDelay * time.Duration(attempt+1))
			}
			continue
		}
		if resp.StatusCode >= 400 {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			detail := ""
			var body map[string]any
			if json.Unmarshal(raw, &body) == nil {
				detail = toStr(body["detail"])
			}
			return &httpStatusError{Code: resp.StatusCode, Detail: detail}
		}
		expected := strings.TrimSpace(resp.Header.Get("X-Package-Sha256"))
		out, err := os.Create(part)
		if err != nil {
			_ = resp.Body.Close()
			return err
		}
		buf := make([]byte, 1024*1024)
		var copyErr error
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				total += n
				hasher.Write(buf[:n])
				if _, werr := out.Write(buf[:n]); werr != nil {
					copyErr = werr
					break
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				copyErr = rerr
				break
			}
		}
		_ = resp.Body.Close()
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(part)
			lastErr = copyErr
			if lastErr == nil {
				lastErr = closeErr
			}
			if attempt+1 < h.attempts {
				time.Sleep(h.retryDelay * time.Duration(attempt+1))
			}
			continue
		}
		actual := hex.EncodeToString(hasher.Sum(nil))
		if expected != "" && actual != expected {
			_ = os.Remove(part)
			return updateErrf("下载包校验失败 %s@%s: 期望 %s, 实际 %s", channel, version, expected, actual)
		}
		if err := os.Rename(part, dest); err != nil {
			_ = os.Remove(part)
			return err
		}
		return nil
	}
	_ = os.Remove(part)
	return updateErrf("下载失败: %s: %v", downloadURL, lastErr)
}

// Updater 负责按通道检查、下载、校验并原子应用到 libpack。
type Updater struct {
	hub       *HubClient
	root      string
	statePath string
}

// NewUpdater 构造更新器；libpack 根目录不存在时创建。
func NewUpdater(hub *HubClient, libpackRoot string) (*Updater, error) {
	root, err := filepath.Abs(libpackRoot)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	return &Updater{
		hub:       hub,
		root:      root,
		statePath: filepath.Join(root, ".rulehub", "state.json"),
	}, nil
}

func (u *Updater) loadState() map[string]map[string]any {
	state := map[string]map[string]any{}
	raw, err := os.ReadFile(u.statePath)
	if err != nil {
		return state
	}
	var parsed map[string]any
	if json.Unmarshal(raw, &parsed) != nil {
		return state
	}
	for k, v := range parsed {
		if m, ok := v.(map[string]any); ok {
			state[k] = m
		}
	}
	return state
}

func (u *Updater) saveState(state map[string]map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(u.statePath), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := u.statePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return retryMove(tmp, u.statePath)
}

// HubHealth 查询 RuleHub 健康状态（CLI status 用）。
func (u *Updater) HubHealth() (map[string]any, error) { return u.hub.Health() }

// AppliedVersions 返回本地已应用的通道版本。
func (u *Updater) AppliedVersions() map[string]string {
	out := map[string]string{}
	for ch, st := range u.loadState() {
		out[ch] = toStr(st["version"])
	}
	return out
}

// UpdateChannel 更新单个通道。返回 {"channel","action",...}。
func (u *Updater) UpdateChannel(channel string, force bool) (map[string]any, error) {
	version, _, err := u.hub.Latest(channel)
	if err != nil {
		var noVer *NoVersionError
		if errors.As(err, &noVer) {
			return map[string]any{"channel": channel, "action": "no-version"}, nil
		}
		return nil, err
	}
	state := u.loadState()
	current := ""
	if st, ok := state[channel]; ok {
		current = toStr(st["version"])
	}
	currentDir := filepath.Join(u.root, filepath.FromSlash(TargetForChannel(channel)))
	localOK := true
	if !IsFileChannel(channel) {
		localOK = dirNonEmpty(currentDir)
	}
	if version == current && !force && localOK {
		return map[string]any{"channel": channel, "version": version, "action": "up-to-date"}, nil
	}
	pkgTmp := filepath.Join(u.root, ".rulehub", "packages")
	if err := os.MkdirAll(pkgTmp, 0o755); err != nil {
		return nil, err
	}
	pkgPath := filepath.Join(pkgTmp, channel+"-"+version+".tar.gz")
	kind := "full"
	since := ""
	if current != "" && localOK {
		// 增量优先；失败（409 增量无益 / 基准被清理等）回退全量。
		if pkgs, err := u.hub.Packages(channel, version, "incremental", current); err == nil && len(pkgs) > 0 {
			if err := u.hub.DownloadToFile(channel, version, "incremental", pkgPath, current); err == nil {
				kind, since = "incremental", current
			}
		}
	}
	if kind == "full" {
		if err := u.hub.DownloadToFile(channel, version, "full", pkgPath, ""); err != nil {
			return nil, err
		}
	}
	defer os.Remove(pkgPath)
	if err := u.applyPackage(channel, version, pkgPath, kind, currentDir); err != nil {
		return nil, err
	}
	state[channel] = map[string]any{
		"version":    version,
		"kind":       kind,
		"base":       since,
		"applied_at": time.Now().Format("2006-01-02 15:04:05"),
	}
	if err := u.saveState(state); err != nil {
		return nil, err
	}
	return map[string]any{"channel": channel, "version": version, "action": "updated", "kind": kind}, nil
}

// Update 批量更新通道（channels 为空时更新服务端全部有版本的通道）；单通道失败不影响其余通道。
func (u *Updater) Update(channels []string, force bool) []map[string]any {
	names := append([]string(nil), channels...)
	if len(names) == 0 {
		chs, err := u.hub.ListChannels()
		if err != nil {
			return []map[string]any{{"channel": "*", "action": "failed", "error": truncate(err.Error(), 300)}}
		}
		for _, ch := range chs {
			if toStr(ch["latest_version"]) != "" {
				names = append(names, toStr(ch["name"]))
			}
		}
	}
	results := make([]map[string]any, 0, len(names))
	for _, ch := range names {
		res, err := u.UpdateChannel(ch, force)
		if err != nil {
			res = map[string]any{"channel": ch, "action": "failed", "error": truncate(err.Error(), 300)}
		}
		results = append(results, res)
	}
	return results
}

func (u *Updater) applyPackage(channel, version, packagePath, kind, currentDir string) error {
	manifest, err := ReadPackageManifest(packagePath)
	if err != nil {
		return updateErrf("%v", err)
	}
	if ch := toStr(manifest["channel"]); ch != "" && ch != channel {
		return updateErrf("包通道不匹配: %s != %s", ch, channel)
	}
	if mv := toStr(manifest["version"]); mv != version {
		return updateErrf("包版本不匹配: %s != %s", mv, version)
	}
	files := toMapSlice(manifest["files"])
	fileChannel := IsFileChannel(channel)
	targetRel := TargetForChannel(channel)
	target := filepath.Join(u.root, filepath.FromSlash(targetRel))
	staging := filepath.Join(u.root, ".rulehub", "staging-"+channel+"-"+strconv.FormatInt(time.Now().UnixMilli(), 10))
	defer os.RemoveAll(staging)

	if fileChannel {
		// 文件型通道：解包到 staging 后逐文件覆盖到 libpack 根，绝不整目录替换。
		if err := os.MkdirAll(staging, 0o755); err != nil {
			return err
		}
		if err := extractTarGz(packagePath, staging); err != nil {
			return updateErrf("%v", err)
		}
		if err := verifyDir(staging, files, "full"); err != nil {
			return err
		}
		for _, f := range files {
			rel, err := syncSafeRelPath(toStr(f["path"]))
			if err != nil {
				return updateErrf("文件型通道包含非法路径: %s", toStr(f["path"]))
			}
			src := filepath.Join(staging, filepath.FromSlash(rel))
			dst := filepath.Join(u.root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			if err := copyFile(src, dst); err != nil {
				return err
			}
		}
		return nil
	}
	if kind == "full" {
		if err := os.MkdirAll(staging, 0o755); err != nil {
			return err
		}
		if err := extractTarGz(packagePath, staging); err != nil {
			return updateErrf("%v", err)
		}
	} else {
		// incremental：基于当前内容复制后应用删除清单与增量文件
		if dirNonEmpty(currentDir) {
			if err := copyDir(currentDir, staging); err != nil {
				return err
			}
		} else if err := os.MkdirAll(staging, 0o755); err != nil {
			return err
		}
		for _, raw := range toStringSlice(manifest["deletes"]) {
			rel, err := syncSafeRelPath(raw)
			if err != nil {
				continue
			}
			_ = os.RemoveAll(filepath.Join(staging, filepath.FromSlash(rel)))
		}
		if err := extractTarGz(packagePath, staging); err != nil {
			return updateErrf("%v", err)
		}
	}
	if err := verifyDir(staging, files, kind); err != nil {
		return err
	}
	return atomicSwap(staging, target)
}

func verifyDir(dir string, files []map[string]any, kind string) error {
	for _, f := range files {
		rel := toStr(f["path"])
		p := filepath.Join(dir, filepath.FromSlash(rel))
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			return updateErrf("应用后缺少文件: %s", rel)
		}
		sum, err := SHA256File(p)
		if err != nil {
			return updateErrf("应用后文件校验失败: %s", rel)
		}
		if want := toStr(f["sha256"]); want != "" && sum != want {
			return updateErrf("应用后文件校验失败: %s", rel)
		}
	}
	return nil
}

func extractTarGz(packagePath, destDir string) error {
	f, err := os.Open(packagePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("更新包损坏: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("更新包损坏: %w", err)
		}
		name := strings.ReplaceAll(hdr.Name, "\\", "/")
		if name == ManifestName {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		rel, err := syncSafeRelPath(name)
		if err != nil {
			return updateErrf("更新包包含非法路径: %s", hdr.Name)
		}
		target := filepath.Join(destDir, filepath.FromSlash(rel))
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
			return copyErr
		}
	}
}

func atomicSwap(staging, target string) error {
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	backup := filepath.Join(parent, "."+filepath.Base(target)+".backup-"+strconv.FormatInt(time.Now().UnixMilli(), 10))
	hadTarget := false
	if _, err := os.Stat(target); err == nil {
		hadTarget = true
		if err := retryMove(target, backup); err != nil {
			return err
		}
	}
	if err := retryMove(staging, target); err != nil {
		if hadTarget {
			_ = retryMove(backup, target) // 回滚：避免目标目录消失
		}
		return err
	}
	if hadTarget {
		_ = os.RemoveAll(backup)
	}
	return nil
}

func retryMove(src, dst string) error {
	var lastErr error
	for i := 0; i < 5; i++ {
		if err := os.Rename(src, dst); err != nil {
			lastErr = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		return nil
	}
	return lastErr
}

func dirNonEmpty(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) > 0
}
