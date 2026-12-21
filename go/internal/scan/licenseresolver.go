package scan

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 本文件是 Python core/license_resolver.py 的 Go 移植：
//   - 离线许可证快照（OPENSCA_LICENSE_SNAPSHOT 或 $OPENSCA_LIBPACK_ROOT/license-snapshot.json）
//   - 本地 LICENSE 文件证据（仅组件自身目录 node_modules/<name>/LICENSE*）
//   - 在线注册表查询（npm / PyPI / Maven POM+父 POM+jar 兜底），离线且未配内网镜像时跳过并计数
//
// 取数优先级与 Python 一致：离线快照 → 本地 LICENSE 文件 → 在线注册表。
// 已有许可证的组件不动（尊重扫描侧/人工填写的值），可重复调用。

const (
	licenseMaxLookups  = 60
	licenseHTTPTimeout = 5 * time.Second
	licenseMaxJarBytes = 25 * 1024 * 1024
	licenseUserAgent   = "opensca-scanner/1.0"
)

// licenseSPDXAliases 是常见许可证写法 → SPDX（键顺序与 Python SPDX_ALIASES 插入顺序一致，
// prefix 匹配依赖该顺序）。
var licenseSPDXAliases = []struct{ alias, spdx string }{
	{"mit", "MIT"},
	{"mit license", "MIT"},
	{"the mit license", "MIT"},
	{"apache 2.0", "Apache-2.0"},
	{"apache-2.0", "Apache-2.0"},
	{"apache license 2.0", "Apache-2.0"},
	{"apache license, version 2.0", "Apache-2.0"},
	{"bsd", "BSD-3-Clause"},
	{"bsd-3-clause", "BSD-3-Clause"},
	{"bsd 3-clause", "BSD-3-Clause"},
	{"bsd-2-clause", "BSD-2-Clause"},
	{"isc", "ISC"},
	{"mpl-2.0", "MPL-2.0"},
	{"mozilla public license 2.0", "MPL-2.0"},
	{"lgpl-3.0", "LGPL-3.0-only"},
	{"gpl-3.0", "GPL-3.0-only"},
	{"gplv3", "GPL-3.0-only"},
	{"gpl-2.0", "GPL-2.0-only"},
	{"gplv2", "GPL-2.0-only"},
	{"agpl-3.0", "AGPL-3.0-only"},
	{"unlicense", "Unlicense"},
	{"the unlicense", "Unlicense"},
	{"0bsd", "0BSD"},
	{"wtfpl", "WTFPL"},
	{"zlib", "Zlib"},
	{"python-2.0", "Python-2.0"},
	{"psf", "Python-2.0"},
}

var licenseSPDXAliasMap = func() map[string]string {
	m := make(map[string]string, len(licenseSPDXAliases))
	for _, item := range licenseSPDXAliases {
		m[item.alias] = item.spdx
	}
	return m
}()

var licenseFileHints = []struct{ hint, spdx string }{
	{"apache license", "Apache-2.0"},
	{"apache software license", "Apache-2.0"},
	{"mit license", "MIT"},
	{"permission is hereby granted, free of charge", "MIT"},
	{"bsd 3-clause", "BSD-3-Clause"},
	{"redistribution and use in source and binary forms", "BSD-3-Clause"},
	{"isc license", "ISC"},
	{"mozilla public license", "MPL-2.0"},
	{"gnu affero general public license", "AGPL-3.0-only"},
	{"gnu lesser general public license", "LGPL-3.0-only"},
	{"gnu general public license", "GPL-3.0-only"},
	{"the unlicense", "Unlicense"},
	{"zlib license", "Zlib"},
}

var licenseEcosystemAliases = map[string]string{
	"npm": "npm", "node": "npm", "javascript": "npm",
	"pip": "pypi", "pypi": "pypi", "python": "pypi", "python-pkg": "pypi",
	"maven": "maven", "java": "maven",
}

// LicenseResolveStats 是许可证补全统计（对应 Python stats 字典）。
type LicenseResolveStats struct {
	Resolved        int
	SkippedDueToCap int
	SkippedOffline  int
}

// LicenseResolver 持有快照/注册表配置、HTTP 客户端与进程内查询缓存。
type LicenseResolver struct {
	MaxLookups   int
	Offline      bool
	SnapshotPath string
	NPMRegistry  string
	PyPIMirror   string
	MavenMirror  string
	Timeout      time.Duration
	HTTPClient   *http.Client

	snapshot       map[string][2]string
	snapshotLoaded bool
	cache          map[string][2]string
}

func envOrValue(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func licenseOfflineMode() bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("OPENSCA_NETWORK_MODE")))
	switch raw {
	case "offline", "air-gapped", "airgapped", "airgap", "none", "disconnected":
		return true
	}
	return false
}

// licenseSnapshotPathFromEnv 对齐 runtime_mode.license_snapshot_path。
func licenseSnapshotPathFromEnv() string {
	if explicit := strings.TrimSpace(os.Getenv("OPENSCA_LICENSE_SNAPSHOT")); explicit != "" {
		return explicit
	}
	if root := strings.TrimSpace(os.Getenv("OPENSCA_LIBPACK_ROOT")); root != "" {
		candidate := filepath.Join(root, "license-snapshot.json")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// NewLicenseResolverFromEnv 按环境变量构建解析器（与 Python 同名变量/默认值一致）。
func NewLicenseResolverFromEnv() *LicenseResolver {
	return &LicenseResolver{
		MaxLookups:   licenseMaxLookups,
		Offline:      licenseOfflineMode(),
		SnapshotPath: licenseSnapshotPathFromEnv(),
		NPMRegistry:  strings.TrimRight(envOrValue("OPENSCA_NPM_REGISTRY", "https://registry.npmjs.org"), "/"),
		PyPIMirror:   strings.TrimRight(envOrValue("OPENSCA_PYPI_MIRROR", "https://pypi.org"), "/"),
		MavenMirror:  strings.TrimRight(envOrValue("OPENSCA_MAVEN_MIRROR", "https://repo1.maven.org"), "/"),
		Timeout:      licenseHTTPTimeout,
		cache:        map[string][2]string{},
	}
}

// registryLookupAllowed 对齐 _registry_lookup_allowed：离线且未配内网镜像 → 跳过注册表查询。
func (r *LicenseResolver) registryLookupAllowed() bool {
	if !r.Offline {
		return true
	}
	return strings.TrimSpace(os.Getenv("OPENSCA_NPM_REGISTRY")) != "" ||
		strings.TrimSpace(os.Getenv("OPENSCA_PYPI_MIRROR")) != "" ||
		strings.TrimSpace(os.Getenv("OPENSCA_MAVEN_MIRROR")) != ""
}

func (r *LicenseResolver) client() *http.Client {
	if r.HTTPClient != nil {
		return r.HTTPClient
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = licenseHTTPTimeout
	}
	return &http.Client{Timeout: timeout}
}

func (r *LicenseResolver) httpGet(url string, maxBytes int64) ([]byte, bool) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("User-Agent", licenseUserAgent)
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false
	}
	if maxBytes <= 0 {
		maxBytes = 8 * 1024 * 1024
	}
	if resp.ContentLength > maxBytes {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	return data, true
}

func (r *LicenseResolver) httpGetText(url string) string {
	data, ok := r.httpGet(url, 8*1024*1024)
	if !ok {
		return ""
	}
	return string(data)
}

func (r *LicenseResolver) httpGetJSON(url string) map[string]any {
	data, ok := r.httpGet(url, 16*1024*1024)
	if !ok {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil {
		return nil
	}
	return out
}

// NormalizeLicenseSPDX 把自由文本许可证归一成 SPDX 标识（对齐 normalize_spdx；无法识别返回空串）。
func NormalizeLicenseSPDX(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	text := strings.ToLower(strings.Join(strings.Fields(raw), " "))
	if text == "" {
		return ""
	}
	if spdx, ok := licenseSPDXAliasMap[text]; ok {
		return spdx
	}
	if idx := strings.LastIndex(text, "::"); idx >= 0 {
		tail := strings.TrimSpace(text[idx+len("::"):])
		if spdx, ok := licenseSPDXAliasMap[tail]; ok {
			return spdx
		}
		for _, item := range licenseSPDXAliases {
			if tail == item.alias || strings.HasPrefix(tail, item.alias+" ") {
				return item.spdx
			}
		}
	}
	for _, item := range licenseSPDXAliases {
		if strings.HasPrefix(text, item.alias) {
			return item.spdx
		}
	}
	return ""
}

// DetectLicenseFromFileContent 从 LICENSE 文件内容前 4000 字节识别 SPDX（对齐 detect_from_license_file）。
func DetectLicenseFromFileContent(content []byte) string {
	if len(content) > 4000 {
		content = content[:4000]
	}
	text := strings.ToLower(string(content))
	for _, h := range licenseFileHints {
		if strings.Contains(text, h.hint) {
			return h.spdx
		}
	}
	return ""
}

func detectLicenseFromFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return DetectLicenseFromFileContent(data)
}

// FindLocalLicense 在组件自身目录（node_modules/<name>/LICENSE*）定位许可证（对齐 find_local_license）。
func FindLocalLicense(projectPath, componentName string) string {
	info, err := os.Stat(projectPath)
	if err != nil || !info.IsDir() {
		return ""
	}
	leaf := componentName
	if idx := strings.LastIndex(componentName, ":"); idx >= 0 {
		leaf = componentName[idx+1:]
	}
	names := []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"}
	candidates := []string{}
	for _, base := range []string{
		filepath.Join(projectPath, "node_modules", componentName),
		filepath.Join(projectPath, "node_modules", leaf),
	} {
		for _, n := range names {
			candidates = append(candidates, filepath.Join(base, n))
		}
	}
	for _, candidate := range candidates {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			if spdx := detectLicenseFromFile(candidate); spdx != "" {
				return spdx
			}
		}
	}
	return ""
}

// LoadLicenseSnapshot 加载离线许可证快照（对齐 load_license_snapshot）。
// 支持 {"npm|lodash@4.17.20": "MIT"} 与 [{"ecosystem","name","version","license"}] 两种写法。
func LoadLicenseSnapshot(path string) map[string][2]string {
	table := map[string][2]string{}
	if strings.TrimSpace(path) == "" {
		return table
	}
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		return table
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return table
	}
	var parsed any
	if json.Unmarshal(data, &parsed) != nil {
		return table
	}
	switch payload := parsed.(type) {
	case map[string]any:
		for key, value := range payload {
			raw := ""
			if s, ok := value.(string); ok {
				raw = s
			} else {
				raw = fmt.Sprint(value)
			}
			spdx := NormalizeLicenseSPDX(raw)
			if spdx == "" {
				continue
			}
			table[key] = [2]string{spdx, spdx}
			if eco, rest, found := strings.Cut(key, "|"); found {
				table[strings.ToLower(strings.TrimSpace(eco))+"|"+strings.TrimSpace(rest)] = [2]string{spdx, spdx}
			}
		}
	case []any:
		for _, raw := range payload {
			item, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(getStr(item, "name", ""))
			version := strings.TrimSpace(getStr(item, "version", ""))
			eco := strings.ToLower(strings.TrimSpace(getStr(item, "ecosystem", "")))
			licenseRaw := item["license"]
			if !pyTruthy(licenseRaw) {
				licenseRaw = item["spdx"]
			}
			spdx := NormalizeLicenseSPDX(pyStringOr(licenseRaw, ""))
			if name != "" && spdx != "" {
				table[eco+"|"+name+"@"+version] = [2]string{spdx, spdx}
				table[name+"@"+version] = [2]string{spdx, spdx}
			}
		}
	}
	return table
}

func (r *LicenseResolver) snapshotTable() map[string][2]string {
	if !r.snapshotLoaded {
		r.snapshot = LoadLicenseSnapshot(r.SnapshotPath)
		r.snapshotLoaded = true
	}
	return r.snapshot
}

// lookupSnapshotLicense 对齐 lookup_snapshot_license。
func (r *LicenseResolver) lookupSnapshotLicense(name, version, ecosystem string) (string, string) {
	table := r.snapshotTable()
	if len(table) == 0 {
		return "", ""
	}
	ecoRaw := strings.ToLower(strings.TrimSpace(ecosystem))
	eco := ecoRaw
	if mapped, ok := licenseEcosystemAliases[ecoRaw]; ok {
		eco = mapped
	}
	for _, key := range []string{
		eco + "|" + name + "@" + version,
		eco + ":" + name + "@" + version,
		name + "@" + version,
	} {
		if hit, ok := table[key]; ok {
			return hit[0], hit[1]
		}
	}
	return "", ""
}

var (
	rePOMLicenses = regexp.MustCompile(`(?s)<licenses>(.*?)</licenses>`)
	rePOMName     = regexp.MustCompile(`(?s)<name>(.*?)</name>`)
	rePOMParent   = regexp.MustCompile(`(?s)<parent>(.*?)</parent>`)
	rePOMGroup    = regexp.MustCompile(`(?s)<groupId>(.*?)</groupId>`)
	rePOMArtifact = regexp.MustCompile(`(?s)<artifactId>(.*?)</artifactId>`)
	rePOMVersion  = regexp.MustCompile(`(?s)<version>(.*?)</version>`)
)

func spdxFromPOM(text string) string {
	block := rePOMLicenses.FindStringSubmatch(text)
	if block == nil {
		return ""
	}
	for _, raw := range rePOMName.FindAllStringSubmatch(block[1], -1) {
		if spdx := NormalizeLicenseSPDX(raw[1]); spdx != "" {
			return spdx
		}
	}
	return ""
}

func parentPOMURL(text, mirrorBase string) string {
	parent := rePOMParent.FindStringSubmatch(text)
	if parent == nil {
		return ""
	}
	body := parent[1]
	group := rePOMGroup.FindStringSubmatch(body)
	artifact := rePOMArtifact.FindStringSubmatch(body)
	version := rePOMVersion.FindStringSubmatch(body)
	if group == nil || artifact == nil || version == nil {
		return ""
	}
	g, a, v := strings.TrimSpace(group[1]), strings.TrimSpace(artifact[1]), strings.TrimSpace(version[1])
	return mirrorBase + "/maven2/" + strings.ReplaceAll(g, ".", "/") + "/" + a + "/" + v + "/" + a + "-" + v + ".pom"
}

func (r *LicenseResolver) licenseFromJar(name, version string) string {
	if !strings.Contains(name, ":") || version == "" {
		return ""
	}
	group, artifact, _ := strings.Cut(name, ":")
	url := r.MavenMirror + "/maven2/" + strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + version + "/" + artifact + "-" + version + ".jar"
	data, ok := r.httpGet(url, licenseMaxJarBytes)
	if !ok {
		return ""
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return ""
	}
	for _, f := range zr.File {
		upper := strings.ToUpper(f.Name)
		if !strings.HasPrefix(upper, "META-INF/") {
			continue
		}
		if !(strings.HasSuffix(upper, "/LICENSE") || strings.HasSuffix(upper, "/LICENSE.TXT") ||
			strings.HasSuffix(upper, "/COPYING") || strings.HasSuffix(upper, "/LICENSE.MD")) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		head := make([]byte, 4096)
		n, _ := io.ReadFull(rc, head)
		rc.Close()
		if spdx := DetectLicenseFromFileContent(head[:n]); spdx != "" {
			return spdx
		}
	}
	return ""
}

func (r *LicenseResolver) lookupMavenLicense(name, version string) (string, string) {
	if !strings.Contains(name, ":") || version == "" {
		return "", ""
	}
	group, artifact, _ := strings.Cut(name, ":")
	url := r.MavenMirror + "/maven2/" + strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + version + "/" + artifact + "-" + version + ".pom"
	text := r.httpGetText(url)
	if text == "" {
		return "", ""
	}
	spdx := spdxFromPOM(text)
	if spdx == "" {
		if parentURL := parentPOMURL(text, r.MavenMirror); parentURL != "" {
			if parentText := r.httpGetText(parentURL); parentText != "" {
				spdx = spdxFromPOM(parentText)
			}
		}
	}
	if spdx == "" {
		spdx = r.licenseFromJar(name, version)
	}
	if spdx != "" {
		return spdx, spdx
	}
	return "", ""
}

// lookupRegistryLicense 对齐 lookup_registry_license（含进程内缓存）。
func (r *LicenseResolver) lookupRegistryLicense(name, version, ecosystem string) (string, string) {
	eco := licenseEcosystemAliases[strings.ToLower(strings.TrimSpace(ecosystem))]
	if eco == "" || name == "" {
		return "", ""
	}
	cacheKey := eco + ":" + name + "@" + version
	if hit, ok := r.cache[cacheKey]; ok {
		return hit[0], hit[1]
	}
	result := [2]string{"", ""}
	switch eco {
	case "npm":
		encoded := strings.ReplaceAll(name, "/", "%2F")
		ver := version
		if ver == "" {
			ver = "latest"
		}
		data := r.httpGetJSON(r.NPMRegistry + "/" + encoded + "/" + ver)
		if data != nil {
			raw := data["license"]
			if !pyTruthy(raw) {
				raw = data["licenses"]
			}
			if list, ok := raw.([]any); ok {
				if len(list) > 0 {
					if first, ok := list[0].(map[string]any); ok {
						raw = first["type"]
					} else {
						raw = ""
					}
				} else {
					raw = ""
				}
			}
			s, _ := raw.(string)
			if spdx := NormalizeLicenseSPDX(s); spdx != "" {
				result = [2]string{spdx, spdx}
			}
		}
	case "maven":
		a, b := r.lookupMavenLicense(name, version)
		result = [2]string{a, b}
	case "pypi":
		ver := version
		if ver == "" {
			ver = "json"
		}
		data := r.httpGetJSON(r.PyPIMirror + "/pypi/" + name + "/" + ver + "/json")
		if data != nil {
			info, _ := data["info"].(map[string]any)
			if info != nil {
				spdx := NormalizeLicenseSPDX(getStr(info, "license", ""))
				if spdx == "" {
					if classifiers, ok := info["classifiers"].([]any); ok {
						for _, c := range classifiers {
							if cs, ok := c.(string); ok {
								if spdx = NormalizeLicenseSPDX(cs); spdx != "" {
									break
								}
							}
						}
					}
				}
				if spdx != "" {
					result = [2]string{spdx, spdx}
				}
			}
		}
	}
	r.cache[cacheKey] = result
	return result[0], result[1]
}

// resolveOne 返回（spdx, source, skipKind）。
func (r *LicenseResolver) resolveOne(comp Component, projectPath string, lookups *int, registryAllowed bool) (string, string, string) {
	if _, snap := r.lookupSnapshotLicense(comp.Name, comp.Version, comp.Language); snap != "" {
		return snap, "libpack-snapshot", ""
	}
	if spdx := FindLocalLicense(projectPath, comp.Name); spdx != "" {
		return spdx, "local-license-file", ""
	}
	if !registryAllowed {
		return "", "", "offline"
	}
	if *lookups >= r.MaxLookups {
		return "", "", "cap"
	}
	*lookups++
	_, spdx := r.lookupRegistryLicense(comp.Name, comp.Version, comp.Language)
	return spdx, "registry", ""
}

func applyLicense(comp *Component, spdx, source string) {
	comp.LicenseSpdxID = spdx
	if comp.LicenseName == "" {
		comp.LicenseName = spdx
	}
	if comp.RawMetadata == nil {
		comp.RawMetadata = map[string]any{}
	}
	comp.RawMetadata["license_source"] = source
}

// ResolveComponents 为缺少许可证的组件补齐 license_name / license_spdx_id（对齐 resolve_license_fields）。
func (r *LicenseResolver) ResolveComponents(components []Component, projectPath string) LicenseResolveStats {
	stats := LicenseResolveStats{}
	registryAllowed := r.registryLookupAllowed()
	lookups := 0
	for i := range components {
		comp := &components[i]
		if comp.LicenseSpdxID != "" || comp.LicenseName != "" {
			continue
		}
		spdx, source, skip := r.resolveOne(*comp, projectPath, &lookups, registryAllowed)
		if skip == "offline" {
			stats.SkippedOffline++
			continue
		}
		if skip == "cap" {
			stats.SkippedDueToCap++
			continue
		}
		if spdx != "" {
			applyLicense(comp, spdx, source)
			stats.Resolved++
		}
	}
	return stats
}

// ResolveEnhancedComponents 为增强组件补齐许可证（对齐 resolve_component_licenses）。
func (r *LicenseResolver) ResolveEnhancedComponents(components []EnhancedComponent, projectPath string) int {
	resolved := 0
	registryAllowed := r.registryLookupAllowed()
	lookups := 0
	for i := range components {
		comp := &components[i].Component
		if comp.LicenseSpdxID != "" || comp.LicenseName != "" {
			continue
		}
		spdx, source, skip := r.resolveOne(*comp, projectPath, &lookups, registryAllowed)
		if skip != "" || spdx == "" {
			continue
		}
		applyLicense(comp, spdx, source)
		resolved++
	}
	return resolved
}
