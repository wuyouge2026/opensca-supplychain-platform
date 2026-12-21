package rulehub

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 上游同步器（与 Python rulehub.syncer 同一 upstream 语法与产物 schema）：
//
//	composite      {"type":"composite","sources":[<下述任意>...]}
//	url-files      {"type":"url-files","files":[{"url":...,"path":<staging相对路径>}]}
//	github-tarball {"type":"github-tarball","url":...,"strip_components":1}
//	osv            {"type":"osv","ecosystems":["PyPI","npm",...]}
//	platform       {"type":"platform","sources":["eol","license","malicious","kev","epss"],"epss_top":50000}

const syncUserAgent = "opensca-rulehub-go/1.0"
const defaultEPSSWhere = 50000

// 这些 URL 变量可被测试覆盖（避免真实公网依赖）。
var (
	osvBaseURL          = "https://osv-vulnerabilities.storage.googleapis.com"
	endoflifeBaseURL    = "https://endoflife.date/api"
	spdxLicensesURL     = "https://raw.githubusercontent.com/spdx/license-list-data/main/json/licenses.json"
	defaultMaliciousURL = "https://codeload.github.com/ossf/malicious-packages/tar.gz/refs/heads/main"
	cisaKevURL          = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	epssURL             = "https://epss.cyentia.com/epss_scores-current.csv.gz"
)

var eolProducts = map[string]string{
	"pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven",
	"debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine",
	"redhat": "rhel", "centos": "centos", "rocky-linux": "rocky-linux",
	"amazon-linux": "amazon-linux", "php": "php", "net": "dotnet", "rails": "rails",
}

// SyncConfig 控制同步 HTTP 行为（超时/下载上限/缓存目录/重试间隔）。
type SyncConfig struct {
	HTTPTimeout      time.Duration
	MaxDownloadBytes int64
	CacheDir         string
	RetryDelay       time.Duration
	Attempts         int
}

// SyncResult 是一次 RunSync 的结果。
type SyncResult struct {
	Written []string         `json:"written"`
	Failed  []map[string]any `json:"failed"`
}

func (c SyncConfig) withDefaults() SyncConfig {
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = 90 * time.Second
	}
	if c.MaxDownloadBytes <= 0 {
		c.MaxDownloadBytes = 2048 * 1024 * 1024
	}
	if c.Attempts <= 0 {
		c.Attempts = 3
	}
	return c
}

// ── HTTP 基础设施：条件请求缓存 + 流式下载 ──────────────────────

func cacheKey(url string) string {
	sum := sha256.Sum256([]byte(url))
	return hex.EncodeToString(sum[:])[:16]
}

func cachePaths(cacheDir, url string) (metaPath, bodyPath string) {
	if cacheDir == "" {
		return "", ""
	}
	base := filepath.Join(cacheDir, cacheKey(url))
	return base + ".meta", base + ".body"
}

type cachedMeta struct {
	URL        string            `json:"url"`
	Validators map[string]string `json:"validators"`
}

func readCacheMeta(cacheDir, url string) map[string]string {
	metaPath, _ := cachePaths(cacheDir, url)
	if metaPath == "" {
		return nil
	}
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return nil
	}
	var m cachedMeta
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m.Validators
}

func writeCacheMeta(cacheDir, url string, validators map[string]string) {
	metaPath, _ := cachePaths(cacheDir, url)
	if metaPath == "" {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return
	}
	raw, _ := json.Marshal(cachedMeta{URL: url, Validators: validators})
	_ = os.WriteFile(metaPath, raw, 0o644)
}

type fetchSource struct {
	resp       *http.Response
	cachedPath string
}

func (f *fetchSource) close() {
	if f != nil && f.resp != nil && f.resp.Body != nil {
		_ = f.resp.Body.Close()
	}
}

func parseValidators(h http.Header) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"Etag", "Last-Modified"} {
		if v := h.Get(k); v != "" {
			key := k
			if key == "Etag" {
				key = "ETag"
			}
			out[key] = v
		}
	}
	return out
}

// requestConditional 执行带 If-None-Match / If-Modified-Since 的 GET。
// 返回 fresh response（调用方负责读取与更新缓存）或缓存文件路径（304 / 网络降级）。
func requestConditional(ctx context.Context, url string, cfg SyncConfig) (*fetchSource, error) {
	cfg = cfg.withDefaults()
	_, bodyPath := cachePaths(cfg.CacheDir, url)
	validators := readCacheMeta(cfg.CacheDir, url)
	client := &http.Client{Timeout: cfg.HTTPTimeout}
	var lastErr error
	for attempt := 0; attempt < cfg.Attempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, fmt.Errorf("请求构造失败: %w", err)
		}
		req.Header.Set("User-Agent", syncUserAgent)
		if v := validators["ETag"]; v != "" {
			req.Header.Set("If-None-Match", v)
		}
		if v := validators["Last-Modified"]; v != "" {
			req.Header.Set("If-Modified-Since", v)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if attempt+1 < cfg.Attempts {
				sleepCtx(ctx, cfg.RetryDelay*time.Duration(attempt+1))
			}
			continue
		}
		if resp.StatusCode == http.StatusNotModified {
			_ = resp.Body.Close()
			if bodyPath != "" {
				if st, err := os.Stat(bodyPath); err == nil && !st.IsDir() {
					return &fetchSource{cachedPath: bodyPath}, nil
				}
			}
			// 无缓存却 304（罕见）：清空 validator 强制全量重取
			validators = nil
			lastErr = fmt.Errorf("HTTP 304 without cache")
			continue
		}
		if resp.StatusCode >= 400 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, url)
		}
		return &fetchSource{resp: resp}, nil
	}
	// 重试耗尽：存在缓存则降级使用旧数据（可用性优先）
	if bodyPath != "" {
		if st, err := os.Stat(bodyPath); err == nil && !st.IsDir() {
			return &fetchSource{cachedPath: bodyPath}, nil
		}
	}
	return nil, fmt.Errorf("下载失败: %s: %v", url, lastErr)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func saveCache(cacheDir, url string, body []byte, validators map[string]string) {
	if cacheDir == "" {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return
	}
	_, bodyPath := cachePaths(cacheDir, url)
	if err := os.WriteFile(bodyPath, body, 0o644); err != nil {
		return
	}
	writeCacheMeta(cacheDir, url, validators)
}

// httpGetBytes 下载小文件（JSON/CSV 等），带条件缓存与缓存降级。
func httpGetBytes(ctx context.Context, url string, cfg SyncConfig, attempts int) ([]byte, error) {
	cfg = cfg.withDefaults()
	if attempts > 0 {
		cfg.Attempts = attempts
	}
	src, err := requestConditional(ctx, url, cfg)
	if err != nil {
		return nil, err
	}
	defer src.close()
	if src.cachedPath != "" {
		return os.ReadFile(src.cachedPath)
	}
	body, err := io.ReadAll(src.resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败 %s: %w", url, err)
	}
	validators := parseValidators(src.resp.Header)
	// 只有校验器存在时才缓存（无条件源每次重取即可）。
	if len(validators) > 0 {
		saveCache(cfg.CacheDir, url, body, validators)
	}
	return body, nil
}

// downloadFile 流式下载大文件到 dest（分块写盘），带大小上限、条件缓存与缓存降级。
func downloadFile(ctx context.Context, url, dest string, cfg SyncConfig) error {
	cfg = cfg.withDefaults()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	src, err := requestConditional(ctx, url, cfg)
	if err != nil {
		return err
	}
	defer src.close()
	if src.cachedPath != "" {
		st, err := os.Stat(src.cachedPath)
		if err != nil {
			return err
		}
		if cfg.MaxDownloadBytes > 0 && st.Size() > cfg.MaxDownloadBytes {
			return fmt.Errorf("缓存体超过下载上限 %dMB: %s", cfg.MaxDownloadBytes/1024/1024, url)
		}
		return copyFile(src.cachedPath, dest)
	}
	if declared := src.resp.ContentLength; declared > 0 && cfg.MaxDownloadBytes > 0 && declared > cfg.MaxDownloadBytes {
		return fmt.Errorf("响应体声明大小 %dMB 超过下载上限 %dMB: %s（可用 RULEHUB_MAX_DOWNLOAD_MB 调整）",
			declared/1024/1024, cfg.MaxDownloadBytes/1024/1024, url)
	}
	part := dest + ".part"
	out, err := os.Create(part)
	if err != nil {
		return err
	}
	var written int64
	buf := make([]byte, 1024*1024)
	for {
		n, readErr := src.resp.Body.Read(buf)
		if n > 0 {
			written += int64(n)
			if cfg.MaxDownloadBytes > 0 && written > cfg.MaxDownloadBytes {
				_ = out.Close()
				_ = os.Remove(part)
				return fmt.Errorf("响应体超过下载上限 %dMB: %s", cfg.MaxDownloadBytes/1024/1024, url)
			}
			if _, werr := out.Write(buf[:n]); werr != nil {
				_ = out.Close()
				_ = os.Remove(part)
				return werr
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = out.Close()
			_ = os.Remove(part)
			return fmt.Errorf("下载中断 %s: %w", url, readErr)
		}
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(part)
		return err
	}
	if err := os.Rename(part, dest); err != nil {
		_ = os.Remove(part)
		return err
	}
	validators := parseValidators(src.resp.Header)
	if cfg.CacheDir != "" && len(validators) > 0 {
		_, bodyPath := cachePaths(cfg.CacheDir, url)
		if copyFile(dest, bodyPath) == nil {
			writeCacheMeta(cfg.CacheDir, url, validators)
		}
	}
	return nil
}

// ── 通用源类型 ───────────────────────────────────────────────

func syncSafeRelPath(rel string) (string, error) {
	rel = strings.TrimSpace(strings.ReplaceAll(rel, "\\", "/"))
	if rel == "" || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("非法相对路径: %q", rel)
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." {
			return "", fmt.Errorf("非法相对路径: %q", rel)
		}
	}
	return rel, nil
}

func writeStagedFile(staging, rel string, data []byte) error {
	clean, err := syncSafeRelPath(rel)
	if err != nil {
		return err
	}
	target := filepath.Join(staging, filepath.FromSlash(clean))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o644)
}

// syncPlatform 执行 platform 类型的子源集合（单个子源失败不影响其他源）。
func syncPlatform(ctx context.Context, upstream map[string]any, staging string, cfg SyncConfig) ([]string, []map[string]any) {
	var written []string
	var failed []map[string]any
	wanted := toStringSlice(upstream["sources"])
	if len(wanted) == 0 {
		wanted = []string{"eol", "license", "malicious", "kev", "epss"}
	}
	for _, name := range wanted {
		produced, err := fetchPlatformSource(ctx, name, upstream, staging, cfg)
		if err != nil {
			failed = append(failed, map[string]any{"source": "platform/" + name, "error": truncate(err.Error(), 500)})
			continue
		}
		for rel, data := range produced {
			if err := writeStagedFile(staging, rel, data); err != nil {
				failed = append(failed, map[string]any{"source": "platform/" + name, "error": truncate(err.Error(), 500)})
				break
			}
			written = append(written, rel)
		}
	}
	return written, failed
}

func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

func fetchPlatformSource(ctx context.Context, name string, upstream map[string]any, staging string, cfg SyncConfig) (map[string][]byte, error) {
	switch name {
	case "eol":
		return fetchEOL(ctx, cfg)
	case "license":
		return fetchLicense(ctx, cfg)
	case "malicious":
		return fetchMalicious(ctx, upstream, staging, cfg)
	case "kev":
		return fetchKEV(ctx, cfg)
	case "epss":
		return fetchEPSS(ctx, upstream, cfg)
	default:
		return nil, fmt.Errorf("未知内置源")
	}
}

func todayString() string { return time.Now().Format("2006-01-02") }

func fetchEOL(ctx context.Context, cfg SyncConfig) (map[string][]byte, error) {
	raw, err := httpGetBytes(ctx, endoflifeBaseURL+"/all.json", cfg, 1)
	if err != nil {
		return map[string][]byte{}, nil // 列表获取失败（限流?）：本子源跳过
	}
	var names []any
	if json.Unmarshal(raw, &names) != nil {
		return map[string][]byte{}, nil
	}
	var products []string
	seen := map[string]bool{}
	for _, item := range names {
		name, ok := item.(string)
		if !ok || name == "" {
			continue
		}
		if _, known := eolProducts[name]; known || !strings.Contains(name, "/") {
			if !seen[name] {
				seen[name] = true
				products = append(products, name)
			}
		}
	}
	out := []map[string]any{}
	cutoff := time.Now().Add(90 * 24 * time.Hour)
	for _, product := range products {
		rawCycles, err := httpGetBytes(ctx, endoflifeBaseURL+"/"+product+".json", cfg, 1)
		if err != nil {
			continue
		}
		var cycles []map[string]any
		if json.Unmarshal(rawCycles, &cycles) != nil {
			continue
		}
		eco := eolProducts[product]
		if eco == "" {
			eco = product
		}
		for _, cycle := range cycles {
			eol := toStr(cycle["eol"])
			if eol == "" {
				continue
			}
			datePart := eol
			if len(datePart) > 10 {
				datePart = datePart[:10]
			}
			ts, err := time.Parse("2006-01-02", datePart)
			if err != nil {
				continue
			}
			if ts.After(cutoff) {
				continue
			}
			eolMonth := eol
			if len(eolMonth) > 7 {
				eolMonth = eolMonth[:7]
			}
			out = append(out, map[string]any{
				"ecosystem":        eco,
				"package":          product,
				"version":          toStr(cycle["cycle"]),
				"max_safe_version": toStr(cycle["latest"]),
				"eol_date":         eolMonth,
			})
		}
	}
	data, _ := json.Marshal(out)
	return map[string][]byte{"eol-db.json": data}, nil
}

func fetchLicense(ctx context.Context, cfg SyncConfig) (map[string][]byte, error) {
	raw, err := httpGetBytes(ctx, spdxLicensesURL, cfg, 0)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Licenses []struct {
			LicenseID     string `json:"licenseId"`
			Name          string `json:"name"`
			IsOsiApproved bool   `json:"isOsiApproved"`
		} `json:"licenses"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("license 数据解析失败: %w", err)
	}
	licenses := make([]map[string]any, 0, len(doc.Licenses))
	for _, it := range doc.Licenses {
		if it.LicenseID == "" {
			continue
		}
		licenses = append(licenses, map[string]any{
			"spdx_id":      it.LicenseID,
			"name":         it.Name,
			"osi_approved": it.IsOsiApproved,
		})
	}
	payload := map[string]any{
		"source":     "spdx-license-list-data",
		"fetched_at": todayString(),
		"licenses":   licenses,
	}
	data, _ := json.Marshal(payload)
	return map[string][]byte{"license_db.json": data}, nil
}

type osvDoc struct {
	Withdrawn bool `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"affected"`
}

func fetchMalicious(ctx context.Context, upstream map[string]any, staging string, cfg SyncConfig) (map[string][]byte, error) {
	url := toStr(upstream["malicious_tarball_url"])
	if url == "" {
		url = defaultMaliciousURL
	}
	tarPath := filepath.Join(staging, ".osv-malicious.tar.gz")
	if err := downloadFile(ctx, url, tarPath, cfg); err != nil {
		return nil, err
	}
	defer os.Remove(tarPath) // 临时 tar 不能残留进版本内容
	f, err := os.Open(tarPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("malicious tarball 损坏: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	type pkgKey struct{ eco, name string }
	seen := map[pkgKey]bool{}
	packages := []map[string]any{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("解包 malicious tarball 失败: %w", err)
		}
		if (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) ||
			!strings.HasSuffix(hdr.Name, ".json") || !strings.Contains(hdr.Name, "/osv/malicious/") {
			continue
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			continue
		}
		var doc osvDoc
		if json.Unmarshal(raw, &doc) != nil || doc.Withdrawn {
			continue
		}
		for _, aff := range doc.Affected {
			eco := strings.ToLower(strings.Split(aff.Package.Ecosystem, "-")[0])
			name := aff.Package.Name
			if eco == "" || name == "" {
				continue
			}
			key := pkgKey{eco, name}
			if seen[key] {
				continue
			}
			seen[key] = true
			packages = append(packages, map[string]any{"ecosystem": eco, "name": name})
		}
	}
	payload := map[string]any{
		"source":     "ossf-malicious-packages",
		"fetched_at": todayString(),
		"packages":   packages,
	}
	data, _ := json.Marshal(payload)
	return map[string][]byte{"malicious_packages.json": data}, nil
}

func fetchKEV(ctx context.Context, cfg SyncConfig) (map[string][]byte, error) {
	raw, err := httpGetBytes(ctx, cisaKevURL, cfg, 0)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("KEV 数据解析失败: %w", err)
	}
	payload := map[string]any{
		"source":          "cisa-kev",
		"fetched_at":      todayString(),
		"count":           doc["count"],
		"vulnerabilities": doc["vulnerabilities"],
	}
	data, _ := json.Marshal(payload)
	return map[string][]byte{"kev.json": data}, nil
}

func fetchEPSS(ctx context.Context, upstream map[string]any, cfg SyncConfig) (map[string][]byte, error) {
	topN := defaultEPSSWhere
	if v := toInt64(upstream["epss_top"]); v > 0 {
		topN = int(v)
	}
	rawGz, err := httpGetBytes(ctx, epssURL, cfg, 0)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(rawGz))
	if err != nil {
		return nil, fmt.Errorf("EPSS 解压失败: %w", err)
	}
	defer gz.Close()
	reader := csv.NewReader(bufio.NewReader(gz))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("EPSS CSV 解析失败: %w", err)
	}
	cveIdx, epssIdx, pctIdx := -1, -1, -1
	scores := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		if len(rec) == 0 {
			continue
		}
		if cveIdx < 0 {
			for i, cell := range rec {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "cve":
					cveIdx = i
				case "epss":
					epssIdx = i
				case "percentile":
					pctIdx = i
				}
			}
			if cveIdx >= 0 && epssIdx >= 0 {
				continue // header 行
			}
			cveIdx = -1
			continue // 注释/元数据行
		}
		if cveIdx >= len(rec) || epssIdx >= len(rec) {
			continue
		}
		cve := strings.TrimSpace(rec[cveIdx])
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		epss, _ := strconv.ParseFloat(strings.TrimSpace(rec[epssIdx]), 64)
		pct := 0.0
		if pctIdx >= 0 && pctIdx < len(rec) {
			pct, _ = strconv.ParseFloat(strings.TrimSpace(rec[pctIdx]), 64)
		}
		scores = append(scores, map[string]any{"cve": cve, "epss": epss, "percentile": pct})
	}
	sort.SliceStable(scores, func(i, j int) bool {
		return asFloat(scores[i]["epss"]) > asFloat(scores[j]["epss"])
	})
	if topN > 0 && len(scores) > topN {
		scores = scores[:topN]
	}
	payload := map[string]any{"source": "first-epss", "fetched_at": todayString(), "top": scores}
	data, _ := json.Marshal(payload)
	return map[string][]byte{"epss-top.json": data}, nil
}

// ── 通用源类型：url-files / github-tarball / osv ───────────────

func syncURLFiles(ctx context.Context, upstream map[string]any, staging string, cfg SyncConfig) ([]string, error) {
	items, _ := upstream["files"].([]any)
	var written []string
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return written, fmt.Errorf("url-files 配置非法: %v", raw)
		}
		rel := strings.TrimSpace(toStr(item["path"]))
		url := strings.TrimSpace(toStr(item["url"]))
		if rel == "" || url == "" {
			return written, fmt.Errorf("url-files 配置非法: %v", item)
		}
		clean, err := syncSafeRelPath(rel)
		if err != nil {
			return written, fmt.Errorf("url-files 配置非法: %v", item)
		}
		target := filepath.Join(staging, filepath.FromSlash(clean))
		if err := downloadFile(ctx, url, target, cfg); err != nil {
			return written, err
		}
		written = append(written, clean)
	}
	return written, nil
}

func syncGitHubTarball(ctx context.Context, upstream map[string]any, staging string, cfg SyncConfig) ([]string, error) {
	url := strings.TrimSpace(toStr(upstream["url"]))
	if url == "" {
		return nil, fmt.Errorf("github-tarball 缺少 url")
	}
	strip := 1
	if v := toInt64(upstream["strip_components"]); v >= 0 && upstream["strip_components"] != nil {
		strip = int(v)
	}
	includePrefix := strings.Trim(strings.TrimSpace(toStr(upstream["include_prefix"])), "/")
	tmpTar := filepath.Join(staging, ".source.tar.gz")
	if err := downloadFile(ctx, url, tmpTar, cfg); err != nil {
		return nil, err
	}
	defer os.Remove(tmpTar)
	f, err := os.Open(tmpTar)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("tarball 损坏: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var written []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return written, fmt.Errorf("解包 tarball 失败: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		parts := strings.Split(hdr.Name, "/")
		if len(parts) <= strip {
			continue
		}
		rel := strings.Join(parts[strip:], "/")
		clean, err := syncSafeRelPath(rel)
		if err != nil {
			return written, err
		}
		if includePrefix != "" && !strings.HasPrefix(clean, includePrefix+"/") {
			continue
		}
		target := filepath.Join(staging, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return written, err
		}
		out, err := os.Create(target)
		if err != nil {
			return written, err
		}
		_, copyErr := io.Copy(out, tr)
		_ = out.Close()
		if copyErr != nil {
			return written, copyErr
		}
		written = append(written, clean)
	}
	return written, nil
}

func syncOSV(ctx context.Context, upstream map[string]any, staging string, cfg SyncConfig) ([]string, error) {
	var written []string
	for _, raw := range toStringSlice(upstream["ecosystems"]) {
		eco := strings.TrimSpace(raw)
		if eco == "" {
			continue
		}
		rel := eco + "/all.zip"
		target := filepath.Join(staging, filepath.FromSlash(rel))
		if err := downloadFile(ctx, osvBaseURL+"/"+eco+"/all.zip", target, cfg); err != nil {
			return written, err
		}
		written = append(written, rel)
	}
	return written, nil
}

// RunSync 执行一次同步，产物写入 stagingDir。
func RunSync(ctx context.Context, upstream map[string]any, stagingDir string, cfg SyncConfig) (SyncResult, error) {
	cfg = cfg.withDefaults()
	if err := os.MkdirAll(stagingDir, 0o755); err != nil {
		return SyncResult{}, err
	}
	result := SyncResult{Written: []string{}, Failed: []map[string]any{}}
	stype := strings.TrimSpace(toStr(upstream["type"]))
	switch stype {
	case "platform":
		w, f := syncPlatform(ctx, upstream, stagingDir, cfg)
		result.Written = append(result.Written, w...)
		result.Failed = append(result.Failed, f...)
	case "composite":
		sources, _ := upstream["sources"].([]any)
		for _, raw := range sources {
			sub, ok := raw.(map[string]any)
			if !ok {
				result.Failed = append(result.Failed, map[string]any{
					"source": truncate(fmt.Sprint(raw), 120), "error": "子源配置必须为对象"})
				continue
			}
			subRes, err := RunSync(ctx, sub, stagingDir, cfg)
			if err != nil {
				rawSub, _ := json.Marshal(sub)
				result.Failed = append(result.Failed, map[string]any{
					"source": truncate(string(rawSub), 120), "error": truncate(err.Error(), 500)})
				continue
			}
			result.Written = append(result.Written, subRes.Written...)
			result.Failed = append(result.Failed, subRes.Failed...)
		}
	case "url-files":
		w, err := syncURLFiles(ctx, upstream, stagingDir, cfg)
		result.Written = append(result.Written, w...)
		if err != nil {
			result.Failed = append(result.Failed, map[string]any{"source": "url-files", "error": truncate(err.Error(), 500)})
		}
	case "github-tarball":
		w, err := syncGitHubTarball(ctx, upstream, stagingDir, cfg)
		result.Written = append(result.Written, w...)
		if err != nil {
			result.Failed = append(result.Failed, map[string]any{"source": "github-tarball", "error": truncate(err.Error(), 500)})
		}
	case "osv":
		w, err := syncOSV(ctx, upstream, stagingDir, cfg)
		result.Written = append(result.Written, w...)
		if err != nil {
			result.Failed = append(result.Failed, map[string]any{"source": "osv", "error": truncate(err.Error(), 500)})
		}
	default:
		return result, fmt.Errorf("不支持的 upstream 类型: %q", stype)
	}
	if len(result.Written) == 0 && len(result.Failed) > 0 {
		return result, fmt.Errorf("全部子源失败: %v", result.Failed)
	}
	return result, nil
}

func toStringSlice(v any) []string {
	list, ok := v.([]any)
	if !ok {
		if strs, ok := v.([]string); ok {
			return strs
		}
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func asFloat(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case int64:
		return float64(t)
	default:
		return 0
	}
}
