package rulehub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUpdaterEndToEndFullThenIncremental(t *testing.T) {
	ts, _, _, _ := newTestEnv(t, nil)
	big := strings.Repeat("0123456789", 200) // 2000 bytes，保持增量差异占比远低于 0.8
	v1Payload := tarGzBytes(t, map[string]string{
		"big.txt": big,
		"a.txt":   "aaaa1111",
		"b.txt":   "bbbb2222",
	})
	code, up := uploadTar(t, ts.URL, "demo", "v1", "v1 notes", "rules.tar.gz", v1Payload, "admintok")
	if code != 200 || up["created"] != true {
		t.Fatalf("upload v1 = %d %#v", code, up)
	}
	root := t.TempDir()
	hub := NewHubClient(ts.URL, "readtok")
	hub.retryDelay = 0
	updater, err := NewUpdater(hub, root)
	if err != nil {
		t.Fatalf("NewUpdater: %v", err)
	}

	results := updater.Update([]string{"demo"}, false)
	if len(results) != 1 || results[0]["action"] != "updated" || results[0]["kind"] != "full" || results[0]["version"] != "v1" {
		t.Fatalf("first update = %#v", results)
	}
	demoDir := filepath.Join(root, "channels", "demo")
	if data, err := os.ReadFile(filepath.Join(demoDir, "big.txt")); err != nil || string(data) != big {
		t.Fatalf("big.txt = %q err=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(demoDir, "a.txt")); err != nil || string(data) != "aaaa1111" {
		t.Fatalf("a.txt = %q err=%v", data, err)
	}
	if updater.AppliedVersions()["demo"] != "v1" {
		t.Fatalf("AppliedVersions = %#v", updater.AppliedVersions())
	}
	if _, err := os.Stat(filepath.Join(root, ".rulehub", "state.json")); err != nil {
		t.Fatalf("state.json missing: %v", err)
	}

	// 版本一致 → up-to-date
	results = updater.Update([]string{"demo"}, false)
	if len(results) != 1 || results[0]["action"] != "up-to-date" {
		t.Fatalf("second update = %#v", results)
	}

	// v2：a 修改、b 删除、c 新增、big 不变 → 应走增量包
	v2Payload := tarGzBytes(t, map[string]string{
		"big.txt": big,
		"a.txt":   "aaaa9999",
		"c.txt":   "cccc3333",
	})
	code, up = uploadTar(t, ts.URL, "demo", "v2", "v2 notes", "rules.tar.gz", v2Payload, "admintok")
	if code != 200 || up["created"] != true {
		t.Fatalf("upload v2 = %d %#v", code, up)
	}
	results = updater.Update([]string{"demo"}, false)
	if len(results) != 1 || results[0]["action"] != "updated" || results[0]["kind"] != "incremental" || results[0]["version"] != "v2" {
		t.Fatalf("incremental update = %#v", results)
	}
	if data, _ := os.ReadFile(filepath.Join(demoDir, "a.txt")); string(data) != "aaaa9999" {
		t.Fatalf("a.txt after v2 = %q", data)
	}
	if _, err := os.Stat(filepath.Join(demoDir, "b.txt")); !os.IsNotExist(err) {
		t.Fatalf("b.txt should be deleted by incremental deletes")
	}
	if data, _ := os.ReadFile(filepath.Join(demoDir, "c.txt")); string(data) != "cccc3333" {
		t.Fatalf("c.txt after v2 = %q", data)
	}
	state := updater.loadState()
	if state["demo"]["kind"] != "incremental" || state["demo"]["base"] != "v1" || state["demo"]["version"] != "v2" {
		t.Fatalf("state after incremental = %#v", state["demo"])
	}
	// 下载的临时包已清理
	entries, _ := os.ReadDir(filepath.Join(root, ".rulehub", "packages"))
	for _, e := range entries {
		t.Fatalf("leftover package file: %s", e.Name())
	}
}

func TestUpdaterFileChannelCustomChannelAndUnknown(t *testing.T) {
	ts, _, _, _ := newTestEnv(t, nil)

	// 文件型通道 license-snapshot：逐文件覆盖到 libpack 根，不整目录替换
	snap := tarGzBytes(t, map[string]string{"license-snapshot.json": `{"version":1}`})
	code, up := uploadTar(t, ts.URL, "license-snapshot", "1", "", "snap.tar.gz", snap, "admintok")
	if code != 200 || up["created"] != true {
		t.Fatalf("upload license-snapshot = %d %#v", code, up)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	hub := NewHubClient(ts.URL, "readtok")
	hub.retryDelay = 0
	updater, err := NewUpdater(hub, root)
	if err != nil {
		t.Fatal(err)
	}
	results := updater.Update([]string{"license-snapshot"}, false)
	if len(results) != 1 || results[0]["action"] != "updated" {
		t.Fatalf("license-snapshot update = %#v", results)
	}
	if data, _ := os.ReadFile(filepath.Join(root, "license-snapshot.json")); string(data) != `{"version":1}` {
		t.Fatalf("license-snapshot.json = %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(root, "keep.txt")); string(data) != "keep" {
		t.Fatalf("file channel wiped libpack root: %q", data)
	}

	// 自定义通道 → channels/{name}/
	custom := tarGzBytes(t, map[string]string{"rules.yaml": "x: 1"})
	code, up = uploadTar(t, ts.URL, "team-rules", "1", "", "r.tar.gz", custom, "admintok")
	if code != 200 {
		t.Fatalf("upload custom = %d %#v", code, up)
	}
	results = updater.Update([]string{"team-rules"}, false)
	if len(results) != 1 || results[0]["action"] != "updated" {
		t.Fatalf("custom update = %#v", results)
	}
	if data, _ := os.ReadFile(filepath.Join(root, "channels", "team-rules", "rules.yaml")); string(data) != "x: 1" {
		t.Fatalf("custom channel file = %q", data)
	}

	// 未知通道：不致命，结果标记 failed
	results = updater.Update([]string{"no-such-channel"}, false)
	if len(results) != 1 || results[0]["action"] != "failed" || !strings.Contains(results[0]["error"].(string), "404") {
		t.Fatalf("unknown channel update = %#v", results)
	}
}

func TestUpdaterCorruptedPackageDetected(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/channels/x/latest", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"channel": "x", "version": "v1", "detail": map[string]any{}})
	})
	mux.HandleFunc("/api/v1/channels/x/packages", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"channel":"x","version":"v1","packages":[]}`))
	})
	mux.HandleFunc("/api/v1/channels/x/download", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Package-Sha256", strings.Repeat("0", 64))
		_, _ = w.Write([]byte("corrupted-package"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	hub := NewHubClient(srv.URL, "readtok")
	hub.retryDelay = 0
	updater, err := NewUpdater(hub, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	results := updater.Update([]string{"x"}, false)
	if len(results) != 1 || results[0]["action"] != "failed" ||
		!strings.Contains(results[0]["error"].(string), "校验失败") {
		t.Fatalf("corrupted package = %#v", results)
	}
}

func TestUpdaterNoVersion(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/channels/empty/latest", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"通道尚无版本: empty"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	hub := NewHubClient(srv.URL, "readtok")
	hub.retryDelay = 0
	updater, err := NewUpdater(hub, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	results := updater.Update([]string{"empty"}, false)
	if len(results) != 1 || results[0]["action"] != "no-version" {
		t.Fatalf("no-version = %#v", results)
	}
}

func TestHubClientDownloadRetryResetsHash(t *testing.T) {
	payload := []byte("the-full-package-bytes")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/download") {
			http.NotFound(w, r)
			return
		}
		n := hits.Add(1)
		w.Header().Set("X-Package-Sha256", digest)
		if n == 1 {
			// 首轮发送部分字节后断连（模拟网络中断）
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)+100))
			_, _ = w.Write(payload[:3])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	hub := NewHubClient(srv.URL, "readtok")
	hub.retryDelay = 0
	hub.attempts = 3
	dest := filepath.Join(t.TempDir(), "pkg.tar.gz")
	if err := hub.DownloadToFile("c", "v1", "full", dest, ""); err != nil {
		t.Fatalf("download retry failed (hash must reset per attempt): %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded payload = %q err=%v", got, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("download attempts = %d, want 2", hits.Load())
	}
}
