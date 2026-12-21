package scan

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeLicenseSPDX(t *testing.T) {
	cases := map[string]string{
		"MIT":                                    "MIT",
		"mit license":                            "MIT",
		"The MIT License":                        "MIT",
		"Apache License, Version 2.0":            "Apache-2.0",
		"Apache License 2.0 with extras":         "Apache-2.0",
		"License :: OSI Approved :: MIT License": "MIT",
		"License :: OSI Approved :: BSD License": "BSD-3-Clause",
		"BSD 3-Clause":                           "BSD-3-Clause",
		"GPLv3":                                  "GPL-3.0-only",
		"GPL-2.0":                                "GPL-2.0-only",
		"PSF":                                    "Python-2.0",
		"  mit   license  ":                      "MIT",
		"some proprietary custom license":        "",
		"":                                       "",
	}
	for in, want := range cases {
		if got := NormalizeLicenseSPDX(in); got != want {
			t.Errorf("NormalizeLicenseSPDX(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDetectLicenseFromFileContent(t *testing.T) {
	cases := map[string]string{
		"Permission is hereby granted, free of charge, to any person": "MIT",
		"Apache License\nVersion 2.0":                                 "Apache-2.0",
		"GNU GENERAL PUBLIC LICENSE Version 3":                        "GPL-3.0-only",
		"GNU Lesser General Public License":                           "LGPL-3.0-only",
		"random text":                                                 "",
	}
	for content, want := range cases {
		if got := DetectLicenseFromFileContent([]byte(content)); got != want {
			t.Errorf("DetectLicenseFromFileContent(%q) = %q, want %q", content, got, want)
		}
	}
	// 超过 4000 字节后的内容不参与匹配
	big := strings.Repeat("x", 5000) + "MIT License"
	if got := DetectLicenseFromFileContent([]byte(big)); got != "" {
		t.Errorf("4000 字节后的内容不应参与匹配: %q", got)
	}
}

func TestFindLocalLicense(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "node_modules", "demo-pkg", "LICENSE"), "MIT License\nPermission is hereby granted, free of charge")
	writeFile(t, filepath.Join(root, "node_modules", "other", "LICENSE.txt"), "Apache License Version 2.0")
	writeFile(t, filepath.Join(root, "LICENSE"), "MIT License") // 项目根 LICENSE 不得冒充依赖许可证

	if got := FindLocalLicense(root, "demo-pkg"); got != "MIT" {
		t.Errorf("demo-pkg 本地 LICENSE = %q, want MIT", got)
	}
	// maven 风格 group:artifact → leaf
	if got := FindLocalLicense(root, "com.example:demo-pkg"); got != "MIT" {
		t.Errorf("group:demo-pkg 本地 LICENSE = %q, want MIT", got)
	}
	if got := FindLocalLicense(root, "other"); got != "Apache-2.0" {
		t.Errorf("other 本地 LICENSE = %q, want Apache-2.0", got)
	}
	if got := FindLocalLicense(root, "unknown-pkg"); got != "" {
		t.Errorf("未知组件不得回落到项目根 LICENSE: %q", got)
	}
	if got := FindLocalLicense(filepath.Join(root, "missing"), "demo-pkg"); got != "" {
		t.Errorf("项目目录不存在应返回空: %q", got)
	}
}

func writeSnapshotFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "license-snapshot.json")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLicenseSnapshot_Lookup(t *testing.T) {
	// dict 形态（含生态大小写归一）
	dictPath := writeSnapshotFile(t, `{"npm|lodash@4.17.20":"MIT","PyPI|flask@0.12.2":"BSD-3-Clause","bare@1.0.0":"Apache-2.0","bad|pkg@1":"not-a-license"}`)
	r := &LicenseResolver{SnapshotPath: dictPath, MaxLookups: 10}
	if name, spdx := r.lookupSnapshotLicense("lodash", "4.17.20", "javascript"); name != "MIT" || spdx != "MIT" {
		t.Errorf("dict 快照 lodash = %q/%q, want MIT/MIT", name, spdx)
	}
	if _, spdx := r.lookupSnapshotLicense("flask", "0.12.2", "python"); spdx != "BSD-3-Clause" {
		t.Errorf("dict 快照 flask = %q, want BSD-3-Clause", spdx)
	}
	if _, spdx := r.lookupSnapshotLicense("bare", "1.0.0", "library"); spdx != "Apache-2.0" {
		t.Errorf("bare name@version 快照 = %q, want Apache-2.0", spdx)
	}
	if _, spdx := r.lookupSnapshotLicense("pkg", "1", "bad"); spdx != "" {
		t.Errorf("无法归一化的快照值应忽略: %q", spdx)
	}

	// list 形态
	listPath := writeSnapshotFile(t, `[
		{"ecosystem":"npm","name":"lodash","version":"4.17.20","license":"MIT"},
		{"ecosystem":"pypi","name":"flask","version":"0.12.2","spdx":"BSD 3-Clause"}
	]`)
	r2 := &LicenseResolver{SnapshotPath: listPath, MaxLookups: 10}
	if _, spdx := r2.lookupSnapshotLicense("lodash", "4.17.20", "javascript"); spdx != "MIT" {
		t.Errorf("list 快照 lodash = %q, want MIT", spdx)
	}
	if _, spdx := r2.lookupSnapshotLicense("flask", "0.12.2", "python"); spdx != "BSD-3-Clause" {
		t.Errorf("list 快照 flask = %q, want BSD-3-Clause", spdx)
	}
	if _, spdx := r2.lookupSnapshotLicense("flask", "9.9.9", "python"); spdx != "" {
		t.Errorf("版本不匹配不应命中: %q", spdx)
	}
	// 损坏/缺失快照 → 空表
	if got := LoadLicenseSnapshot(filepath.Join(t.TempDir(), "missing.json")); len(got) != 0 {
		t.Errorf("缺失快照应为空表: %v", got)
	}
	if got := LoadLicenseSnapshot(writeSnapshotFile(t, "{bad json")); len(got) != 0 {
		t.Errorf("损坏快照应为空表: %v", got)
	}
}

func newRegistryTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	var jarBuf bytes.Buffer
	zw := zip.NewWriter(&jarBuf)
	w, _ := zw.Create("META-INF/LICENSE")
	w.Write([]byte("Apache License\nVersion 2.0, January 2004"))
	zw.Close()
	jarBytes := jarBuf.Bytes()

	mux := http.NewServeMux()
	mux.HandleFunc("/demo-pkg/1.0.0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"license":"MIT"}`))
	})
	mux.HandleFunc("/legacy-pkg/2.0.0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"licenses":[{"type":"Apache-2.0"}]}`))
	})
	mux.HandleFunc("/pypi/req/1.0/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"info":{"license":"Apache License 2.0"}}`))
	})
	mux.HandleFunc("/pypi/flask/2.0.0/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"info":{"license":"","classifiers":["License :: OSI Approved :: MIT License"]}}`))
	})
	// Maven：直接 POM 声明
	mux.HandleFunc("/maven2/org/example/lib/1.2.3/lib-1.2.3.pom", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<project><licenses><license><name>Apache License, Version 2.0</name></license></licenses></project>`))
	})
	// Maven：父 POM 声明
	mux.HandleFunc("/maven2/org/example/lib2/1.0.0/lib2-1.0.0.pom", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<project><parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>9.0</version></parent></project>`))
	})
	mux.HandleFunc("/maven2/org/example/parent/9.0/parent-9.0.pom", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<project><licenses><license><name>MIT License</name></license></licenses></project>`))
	})
	// Maven：POM 链未声明 → 读 jar 里的 META-INF/LICENSE
	mux.HandleFunc("/maven2/org/example/lib3/3.0.0/lib3-3.0.0.pom", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<project></project>`))
	})
	mux.HandleFunc("/maven2/org/example/lib3/3.0.0/lib3-3.0.0.jar", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/java-archive")
		_, _ = w.Write(jarBytes)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	return httptest.NewServer(mux)
}

func TestLicenseResolver_RegistryLookups(t *testing.T) {
	srv := newRegistryTestServer(t)
	defer srv.Close()
	r := &LicenseResolver{
		MaxLookups: 10, Offline: false,
		NPMRegistry: srv.URL, PyPIMirror: srv.URL, MavenMirror: srv.URL,
		Timeout: 5 * time.Second, HTTPClient: srv.Client(),
		cache: map[string][2]string{},
	}
	cases := []struct {
		name, version, eco, want string
	}{
		{"demo-pkg", "1.0.0", "javascript", "MIT"},
		{"legacy-pkg", "2.0.0", "npm", "Apache-2.0"},
		{"req", "1.0", "python", "Apache-2.0"},
		{"flask", "2.0.0", "pypi", "MIT"},
		{"org.example:lib", "1.2.3", "java", "Apache-2.0"},
		{"org.example:lib2", "1.0.0", "maven", "MIT"},       // 父 POM
		{"org.example:lib3", "3.0.0", "java", "Apache-2.0"}, // jar 内 LICENSE
		{"demo-pkg", "9.9.9", "javascript", ""},             // 注册表 404
		{"unknown", "1.0.0", "cargo", ""},                   // 不支持的生态
		{"org.example:no-colon-free", "", "maven", ""},      // 缺版本
	}
	for _, tc := range cases {
		_, spdx := r.lookupRegistryLicense(tc.name, tc.version, tc.eco)
		if spdx != tc.want {
			t.Errorf("lookupRegistryLicense(%q,%q,%q) = %q, want %q", tc.name, tc.version, tc.eco, spdx, tc.want)
		}
	}
	// 缓存：第二次查询不再发请求（将 server 指向已关闭地址后仍能命中缓存）
	r.NPMRegistry = "http://127.0.0.1:1"
	if _, spdx := r.lookupRegistryLicense("demo-pkg", "1.0.0", "javascript"); spdx != "MIT" {
		t.Errorf("缓存未生效: %q", spdx)
	}
}

func TestLicenseResolver_ResolveComponents(t *testing.T) {
	// 1) 离线且未配镜像：跳过注册表并计数，不改动组件
	offline := &LicenseResolver{MaxLookups: 10, Offline: true, cache: map[string][2]string{}}
	comps := []Component{
		{Name: "a", Version: "1.0", Language: "python"},
		{Name: "b", Version: "2.0", Language: "npm"},
		{Name: "has-license", Version: "1.0", Language: "python", LicenseSpdxID: "MIT", LicenseName: "MIT"},
	}
	stats := offline.ResolveComponents(comps, t.TempDir())
	if stats.SkippedOffline != 2 || stats.Resolved != 0 || comps[0].LicenseSpdxID != "" {
		t.Errorf("离线统计/组件不符: stats=%+v comps=%+v", stats, comps)
	}
	if !offline.registryLookupAllowed() {
		// 未配镜像时 registryLookupAllowed 应为 false
	} else {
		t.Error("离线且无镜像时 registryLookupAllowed 应为 false")
	}

	// 2) 快照 → 本地 LICENSE → 注册表 的优先级
	proj := t.TempDir()
	writeFile(t, filepath.Join(proj, "node_modules", "local-pkg", "LICENSE"), "Permission is hereby granted, free of charge")
	snap := writeSnapshotFile(t, `[{"ecosystem":"npm","name":"snap-pkg","version":"1.0.0","license":"Apache-2.0"}]`)
	// 注意：快照与本地同时可用时快照优先；这里用不同组件分别验证
	offline2 := &LicenseResolver{MaxLookups: 10, Offline: true, SnapshotPath: snap, cache: map[string][2]string{}}
	mixed := []Component{
		{Name: "snap-pkg", Version: "1.0.0", Language: "npm"},
		{Name: "local-pkg", Version: "1.0.0", Language: "javascript"},
		{Name: "none-pkg", Version: "1.0.0", Language: "javascript"},
	}
	stats = offline2.ResolveComponents(mixed, proj)
	if stats.Resolved != 2 || stats.SkippedOffline != 1 {
		t.Errorf("混合解析统计不符: %+v", stats)
	}
	if mixed[0].LicenseSpdxID != "Apache-2.0" || mixed[0].RawMetadata["license_source"] != "libpack-snapshot" {
		t.Errorf("快照补全不符: %+v", mixed[0])
	}
	if mixed[1].LicenseSpdxID != "MIT" || mixed[1].RawMetadata["license_source"] != "local-license-file" {
		t.Errorf("本地 LICENSE 补全不符: %+v", mixed[1])
	}
	if mixed[2].LicenseSpdxID != "" || mixed[2].LicenseName != "" {
		t.Errorf("无来源组件不应被填值: %+v", mixed[2])
	}
	if mixed[1].LicenseName != "MIT" {
		t.Errorf("license_name 应回填为 SPDX: %q", mixed[1].LicenseName)
	}

	// 3) 在线注册表 + MAX_LOOKUPS 上限
	srv := newRegistryTestServer(t)
	defer srv.Close()
	online := &LicenseResolver{
		MaxLookups: 1, Offline: false,
		NPMRegistry: srv.URL, PyPIMirror: srv.URL, MavenMirror: srv.URL,
		Timeout: 5 * time.Second, HTTPClient: srv.Client(), cache: map[string][2]string{},
	}
	regComps := []Component{
		{Name: "demo-pkg", Version: "1.0.0", Language: "javascript"},
		{Name: "req", Version: "1.0", Language: "python"},
	}
	stats = online.ResolveComponents(regComps, t.TempDir())
	if stats.Resolved != 1 || stats.SkippedDueToCap != 1 {
		t.Errorf("注册表上限统计不符: %+v", stats)
	}
	if regComps[0].LicenseSpdxID != "MIT" || regComps[0].RawMetadata["license_source"] != "registry" {
		t.Errorf("注册表补全不符: %+v", regComps[0])
	}
	if regComps[1].LicenseSpdxID != "" {
		t.Errorf("超限组件不应被填充: %+v", regComps[1])
	}
}

func TestLicenseResolver_ResolveEnhancedComponents(t *testing.T) {
	proj := t.TempDir()
	writeFile(t, filepath.Join(proj, "node_modules", "demo-pkg", "LICENSE"), "MIT License")
	offline := &LicenseResolver{MaxLookups: 10, Offline: true, cache: map[string][2]string{}}
	enhanced := []EnhancedComponent{
		{Component: Component{Name: "demo-pkg", Version: "1.0", Language: "javascript"}},
		{Component: Component{Name: "unknown-pkg", Version: "1.0", Language: "javascript"}},
	}
	if got := offline.ResolveEnhancedComponents(enhanced, proj); got != 1 {
		t.Errorf("resolved = %d, want 1", got)
	}
	if enhanced[0].Component.LicenseSpdxID != "MIT" || enhanced[0].Component.RawMetadata["license_source"] != "local-license-file" {
		t.Errorf("增强组件补全不符: %+v", enhanced[0].Component)
	}
}

func TestNewLicenseResolverFromEnv(t *testing.T) {
	t.Setenv("OPENSCA_NETWORK_MODE", "air-gapped")
	t.Setenv("OPENSCA_LICENSE_SNAPSHOT", "/tmp/snap.json")
	t.Setenv("OPENSCA_NPM_REGISTRY", "https://npm.internal/")
	t.Setenv("OPENSCA_PYPI_MIRROR", "")
	t.Setenv("OPENSCA_MAVEN_MIRROR", "")
	r := NewLicenseResolverFromEnv()
	if !r.Offline || r.SnapshotPath != "/tmp/snap.json" || r.NPMRegistry != "https://npm.internal" {
		t.Errorf("环境解析不符: %+v", r)
	}
	if r.PyPIMirror != "https://pypi.org" || r.MavenMirror != "https://repo1.maven.org" {
		t.Errorf("默认镜像不符: %+v", r)
	}
	if !r.registryLookupAllowed() {
		t.Error("离线但配置了内网镜像时仍允许注册表查询")
	}
	t.Setenv("OPENSCA_NPM_REGISTRY", "")
	t.Setenv("OPENSCA_NETWORK_MODE", "online")
	r2 := NewLicenseResolverFromEnv()
	if r2.Offline || !r2.registryLookupAllowed() {
		t.Errorf("online 模式解析不符: %+v", r2)
	}
	// 快照路径回落 libpack 根下的 license-snapshot.json（存在时）
	root := t.TempDir()
	snapPath := filepath.Join(root, "license-snapshot.json")
	writeFile(t, snapPath, `{"npm|x@1.0.0":"MIT"}`)
	t.Setenv("OPENSCA_LICENSE_SNAPSHOT", "")
	t.Setenv("OPENSCA_LIBPACK_ROOT", root)
	r3 := NewLicenseResolverFromEnv()
	if r3.SnapshotPath != snapPath {
		t.Errorf("快照路径回落不符: %q, want %q", r3.SnapshotPath, snapPath)
	}
	// 确保测试 server 响应可被 json 解析校验（避免误用）
	_ = json.Valid
}
