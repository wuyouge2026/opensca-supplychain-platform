package rulehub

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSyncCfg(t *testing.T) SyncConfig {
	t.Helper()
	return SyncConfig{
		HTTPTimeout:      5 * time.Second,
		MaxDownloadBytes: 4 * 1024 * 1024,
		CacheDir:         t.TempDir(),
		RetryDelay:       0,
		Attempts:         2,
	}
}

func TestRunSyncURLFilesAndPathTraversal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello-rules"))
	}))
	defer srv.Close()
	staging := t.TempDir()
	cfg := testSyncCfg(t)

	res, err := RunSync(context.Background(), map[string]any{
		"type": "url-files",
		"files": []any{
			map[string]any{"url": srv.URL + "/x.json", "path": "sub/x.json"},
		},
	}, staging, cfg)
	if err != nil || len(res.Written) != 1 || res.Written[0] != "sub/x.json" {
		t.Fatalf("RunSync url-files = %#v err=%v", res, err)
	}
	data, err := os.ReadFile(filepath.Join(staging, "sub", "x.json"))
	if err != nil || string(data) != "hello-rules" {
		t.Fatalf("staged content = %q err=%v", data, err)
	}

	// 路径穿越配置必须被拒绝（不得写到 staging 之外）
	_, err = RunSync(context.Background(), map[string]any{
		"type": "url-files",
		"files": []any{
			map[string]any{"url": srv.URL + "/evil", "path": "../evil.txt"},
		},
	}, staging, cfg)
	if err == nil {
		t.Fatalf("path traversal config should fail")
	}
	if _, statErr := os.Stat(filepath.Join(filepath.Dir(staging), "evil.txt")); statErr == nil {
		t.Fatalf("traversal file escaped staging")
	}
}

func makeTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestRunSyncGitHubTarballStripAndIncludePrefix(t *testing.T) {
	tarball := makeTarGz(t, map[string]string{
		"repo-main/a.txt":         "A",
		"repo-main/sub/b.txt":     "B",
		"repo-main/test/skip.txt": "S",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tarball)
	}))
	defer srv.Close()

	staging := t.TempDir()
	cfg := testSyncCfg(t)
	res, err := RunSync(context.Background(), map[string]any{
		"type": "github-tarball", "url": srv.URL + "/repo.tar.gz", "strip_components": 1,
	}, staging, cfg)
	if err != nil || len(res.Written) != 3 {
		t.Fatalf("github-tarball = %#v err=%v", res, err)
	}
	if data, err := os.ReadFile(filepath.Join(staging, "a.txt")); err != nil || string(data) != "A" {
		t.Fatalf("a.txt = %q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(staging, ".source.tar.gz")); !os.IsNotExist(err) {
		t.Fatalf("temp tarball left in staging")
	}

	// include_prefix 过滤
	staging2 := t.TempDir()
	res, err = RunSync(context.Background(), map[string]any{
		"type": "github-tarball", "url": srv.URL + "/repo.tar.gz",
		"strip_components": 1, "include_prefix": "sub",
	}, staging2, cfg)
	if err != nil || len(res.Written) != 1 || res.Written[0] != "sub/b.txt" {
		t.Fatalf("include_prefix sync = %#v err=%v", res, err)
	}
}

func TestRunSyncCompositeCollectsChildren(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("v:" + r.URL.Path))
	}))
	defer srv.Close()
	staging := t.TempDir()
	res, err := RunSync(context.Background(), map[string]any{
		"type": "composite",
		"sources": []any{
			map[string]any{"type": "url-files", "files": []any{map[string]any{"url": srv.URL + "/1", "path": "one.txt"}}},
			map[string]any{"type": "url-files", "files": []any{map[string]any{"url": srv.URL + "/2", "path": "two.txt"}}},
		},
	}, staging, testSyncCfg(t))
	if err != nil || len(res.Written) != 2 {
		t.Fatalf("composite = %#v err=%v", res, err)
	}
	if _, err := os.Stat(filepath.Join(staging, "one.txt")); err != nil {
		t.Fatalf("one.txt missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(staging, "two.txt")); err != nil {
		t.Fatalf("two.txt missing: %v", err)
	}
}

func TestHTTPGetConditionalCacheAndFallback(t *testing.T) {
	var hits atomic.Int32
	var sawINM atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			sawINM.Store(true)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("payload-v1"))
	}))
	cfg := testSyncCfg(t)

	b1, err := httpGetBytes(context.Background(), srv.URL+"/f.json", cfg, 0)
	if err != nil || string(b1) != "payload-v1" || hits.Load() != 1 {
		t.Fatalf("first get = %q hits=%d err=%v", b1, hits.Load(), err)
	}
	// 第二次带 If-None-Match → 304 → 复用缓存
	b2, err := httpGetBytes(context.Background(), srv.URL+"/f.json", cfg, 0)
	if err != nil || string(b2) != "payload-v1" || hits.Load() != 2 || !sawINM.Load() {
		t.Fatalf("second get = %q hits=%d inm=%v err=%v", b2, hits.Load(), sawINM.Load(), err)
	}
	// 服务不可用 → 网络重试失败后降级用缓存
	srv.Close()
	b3, err := httpGetBytes(context.Background(), srv.URL+"/f.json", cfg, 0)
	if err != nil || string(b3) != "payload-v1" {
		t.Fatalf("cached fallback = %q err=%v", b3, err)
	}
}

func TestDownloadFileMaxBytesGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 2048))
	}))
	defer srv.Close()
	cfg := testSyncCfg(t)
	cfg.MaxDownloadBytes = 1024
	dest := filepath.Join(t.TempDir(), "big.bin")
	err := downloadFile(context.Background(), srv.URL+"/big", dest, cfg)
	if err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("expected size limit error, got %v", err)
	}
	if _, statErr := os.Stat(dest + ".part"); !os.IsNotExist(statErr) {
		t.Fatalf("part file left behind")
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("dest should not exist after failed download")
	}
}

func TestPlatformLicenseAndEPSSParsing(t *testing.T) {
	oldLicense, oldEPSS := spdxLicensesURL, epssURL
	t.Cleanup(func() { spdxLicensesURL, epssURL = oldLicense, oldEPSS })

	licenseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"licenses": []any{
				map[string]any{"licenseId": "MIT", "name": "MIT License", "isOsiApproved": true},
				map[string]any{"licenseId": "", "name": "skip"},
			},
		})
	}))
	defer licenseSrv.Close()
	spdxLicensesURL = licenseSrv.URL

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte("#model_version:v1,score_date:2026-01-01\ncve,epss,percentile\nCVE-2024-0001,0.10,0.20\nCVE-2024-0002,0.90,0.99\n"))
		_ = gz.Close()
		_, _ = w.Write(buf.Bytes())
	}))
	defer epssSrv.Close()
	epssURL = epssSrv.URL

	staging := t.TempDir()
	res, err := RunSync(context.Background(), map[string]any{
		"type": "platform", "sources": []any{"license", "epss"}, "epss_top": 1,
	}, staging, testSyncCfg(t))
	if err != nil {
		t.Fatalf("platform sync: %v", err)
	}
	if len(res.Written) != 2 {
		t.Fatalf("platform written = %v", res.Written)
	}
	var licenseDoc struct {
		Source   string `json:"source"`
		Licenses []struct {
			SPDXID string `json:"spdx_id"`
			Osi    bool   `json:"osi_approved"`
		} `json:"licenses"`
	}
	raw, _ := os.ReadFile(filepath.Join(staging, "license_db.json"))
	if err := json.Unmarshal(raw, &licenseDoc); err != nil || licenseDoc.Source != "spdx-license-list-data" ||
		len(licenseDoc.Licenses) != 1 || licenseDoc.Licenses[0].SPDXID != "MIT" || !licenseDoc.Licenses[0].Osi {
		t.Fatalf("license_db.json = %s err=%v", raw, err)
	}
	var epssDoc struct {
		Top []struct {
			CVE  string  `json:"cve"`
			EPSS float64 `json:"epss"`
		} `json:"top"`
	}
	raw, _ = os.ReadFile(filepath.Join(staging, "epss-top.json"))
	if err := json.Unmarshal(raw, &epssDoc); err != nil || len(epssDoc.Top) != 1 || epssDoc.Top[0].CVE != "CVE-2024-0002" {
		t.Fatalf("epss-top.json = %s err=%v", raw, err)
	}
}

func TestPlatformUnknownSourceIsReportedAsFailed(t *testing.T) {
	_, err := RunSync(context.Background(), map[string]any{
		"type": "platform", "sources": []any{"nope"},
	}, t.TempDir(), testSyncCfg(t))
	if err == nil || !strings.Contains(err.Error(), "全部子源失败") {
		t.Fatalf("unknown platform source err = %v", err)
	}
	_, err = RunSync(context.Background(), map[string]any{"type": "mystery"}, t.TempDir(), testSyncCfg(t))
	if err == nil || !strings.Contains(err.Error(), "不支持的 upstream 类型") {
		t.Fatalf("unknown upstream err = %v", err)
	}
}

var _ = fmt.Sprintf
