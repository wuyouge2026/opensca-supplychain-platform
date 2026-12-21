package rulehub

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestEnv(t *testing.T, mutate func(*Config)) (*httptest.Server, *Server, *Store, Config) {
	t.Helper()
	cfg := Config{
		DataDir:         t.TempDir(),
		Host:            "127.0.0.1",
		Port:            0,
		MaxUploadMB:     10,
		SyncTimeout:     5,
		KeepVersions:    5,
		JobStaleSeconds: 3600,
		Version:         "test",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	store, err := NewStore(cfg.DBPath())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	tokens := NewTokenRegistry([]TokenPair{{Name: "admin", Token: "admintok"}, {Name: "scanner", Token: "readtok"}})
	srv, err := NewServer(cfg, store, tokens)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = store.Close()
	})
	return ts, srv, store, cfg
}

func doReq(t *testing.T, method, u, token, contentType string, body []byte) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, u, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func doJSONReq(t *testing.T, method, u, token string, body any) (int, map[string]any) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	code, resp := doReq(t, method, u, token, "application/json", raw)
	var out map[string]any
	_ = json.Unmarshal(resp, &out)
	return code, out
}

func tarGzBytes(t *testing.T, files map[string]string) []byte {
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
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func uploadTar(t *testing.T, baseURL, channel, version, notes, filename string, payload []byte, token string) (int, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()
	u := baseURL + "/api/v1/channels/" + url.PathEscape(channel) + "/upload"
	params := url.Values{}
	if version != "" {
		params.Set("version", version)
	}
	if notes != "" {
		params.Set("notes", notes)
	}
	if enc := params.Encode(); enc != "" {
		u += "?" + enc
	}
	code, raw := doReq(t, http.MethodPost, u, token, mw.FormDataContentType(), body.Bytes())
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return code, out
}

func TestHealthAuthAndDefaultChannels(t *testing.T) {
	ts, _, _, _ := newTestEnv(t, nil)

	code, body := doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/health", "", nil)
	if code != 200 || body["status"] != "ok" || body["service"] != "rulehub" {
		t.Fatalf("health = %d %#v", code, body)
	}
	code, body = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels", "", nil)
	if code != 401 || !strings.Contains(fmt.Sprint(body["detail"]), "Bearer") {
		t.Fatalf("no token = %d %#v", code, body)
	}
	code, body = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels", "readtok", nil)
	if code != 200 {
		t.Fatalf("list channels = %d %#v", code, body)
	}
	channels, _ := body["channels"].([]any)
	if len(channels) != 6 {
		t.Fatalf("default channels = %d, want 6", len(channels))
	}
	names := map[string]bool{}
	for _, item := range channels {
		m := item.(map[string]any)
		names[m["name"].(string)] = true
	}
	for _, want := range []string{"platform", "trivy-db", "osv", "semgrep-rules", "license-snapshot", "models"} {
		if !names[want] {
			t.Fatalf("missing default channel %q", want)
		}
	}
	code, body = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/auth/whoami", "readtok", nil)
	if code != 200 || body["name"] != "scanner" || body["role"] != "reader" {
		t.Fatalf("whoami reader = %d %#v", code, body)
	}
	code, body = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/auth/whoami", "admintok", nil)
	if code != 200 || body["role"] != "admin" {
		t.Fatalf("whoami admin = %d %#v", code, body)
	}

	// reader 不能写
	code, body = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels", "readtok",
		map[string]any{"name": "x", "kind": "upload"})
	if code != 403 || !strings.Contains(fmt.Sprint(body["detail"]), "admin") {
		t.Fatalf("reader create channel = %d %#v", code, body)
	}
	// admin 页
	code, raw := doReq(t, http.MethodGet, ts.URL+"/admin", "", "", nil)
	if code != 200 || !strings.Contains(string(raw), "RuleHub") {
		t.Fatalf("admin page = %d", code)
	}
}

func TestAuthPreservesMultipleTokensAndRejectsUnknown(t *testing.T) {
	reg := NewTokenRegistry([]TokenPair{
		{Name: "admin", Token: "tok-old-admin"},
		{Name: "admin", Token: "tok-new-admin"},
		{Name: "scanner", Token: "tok-reader"},
	})
	for _, tok := range []string{"tok-old-admin", "tok-new-admin"} {
		id, ok := reg.Authenticate(tok)
		if !ok || id.Role != RoleAdmin {
			t.Fatalf("admin token %q rejected: %#v %v", tok, id, ok)
		}
	}
	if id, ok := reg.Authenticate("tok-reader"); !ok || id.Role != RoleReader {
		t.Fatalf("reader token rejected: %#v %v", id, ok)
	}
	if _, ok := reg.Authenticate("tok-revoked"); ok {
		t.Fatalf("unknown token accepted")
	}
	if BearerToken("Bearer abc") != "abc" || BearerToken("bearer  x ") != "x" || BearerToken("Basic x") != "" {
		t.Fatalf("BearerToken parse wrong")
	}
}

func TestUploadPublishDownloadAndIncremental(t *testing.T) {
	ts, _, _, _ := newTestEnv(t, nil)

	v1Payload := tarGzBytes(t, map[string]string{
		"a.txt":     "one",
		"b.txt":     "two",
		"sub/c.txt": "three",
	})
	code, up := uploadTar(t, ts.URL, "demo", "", "v1 notes", "rules.tar.gz", v1Payload, "admintok")
	if code != 200 || up["created"] != true || up["channel"] != "demo" {
		t.Fatalf("upload v1 = %d %#v", code, up)
	}
	v1 := up["version"].(string)
	if v1 == "" || up["file_count"].(float64) != 3 {
		t.Fatalf("upload v1 result = %#v", up)
	}
	if up["total_size"].(float64) != float64(len("one")+len("two")+len("three")) {
		t.Fatalf("total_size = %#v", up["total_size"])
	}

	// 自动建通道（kind=upload）
	code, ch := doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels", "readtok", nil)
	if code != 200 {
		t.Fatalf("channels = %d", code)
	}
	var demoChannel map[string]any
	for _, item := range ch["channels"].([]any) {
		m := item.(map[string]any)
		if m["name"] == "demo" {
			demoChannel = m
		}
	}
	if demoChannel == nil || demoChannel["kind"] != "upload" || demoChannel["latest_version"] != v1 {
		t.Fatalf("demo channel = %#v", demoChannel)
	}

	// manifest
	code, manifestResp := doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels/demo/manifest?version="+v1, "readtok", nil)
	if code != 200 {
		t.Fatalf("manifest = %d %#v", code, manifestResp)
	}
	manifest := manifestResp["manifest"].(map[string]any)
	files := manifest["files"].([]any)
	if len(files) != 3 || manifest["kind"] != "full" || manifest["notes"] != "v1 notes" {
		t.Fatalf("manifest = %#v", manifest)
	}

	// packages full
	code, pkgResp := doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels/demo/packages?version="+v1+"&kind=full", "readtok", nil)
	if code != 200 {
		t.Fatalf("packages = %d %#v", code, pkgResp)
	}
	pkgs := pkgResp["packages"].([]any)
	if len(pkgs) != 1 {
		t.Fatalf("packages = %#v", pkgs)
	}
	pkg := pkgs[0].(map[string]any)
	sha, _ := pkg["sha256"].(string)
	if len(sha) != 64 || pkg["filename"] != "full-"+v1+".tar.gz" {
		t.Fatalf("pkg = %#v", pkg)
	}

	// download full + headers + manifest inside tar
	code, raw := doReq(t, http.MethodGet, ts.URL+"/api/v1/channels/demo/download?version="+v1+"&kind=full", "readtok", "", nil)
	if code != 200 {
		t.Fatalf("download full = %d", code)
	}
	pkgPath := filepath.Join(t.TempDir(), "full.tar.gz")
	if err := os.WriteFile(pkgPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	inside, err := ReadPackageManifest(pkgPath)
	if err != nil || inside["kind"] != "full" || inside["version"] != v1 {
		t.Fatalf("full package manifest = %#v err=%v", inside, err)
	}

	// 幂等：相同内容再传（即使指定 version）→ created=false、version 仍为 v1
	code, upAgain := uploadTar(t, ts.URL, "demo", "v-should-not-create", "", "rules.tar.gz", v1Payload, "admintok")
	if code != 200 || upAgain["created"] != false || upAgain["version"] != v1 {
		t.Fatalf("idempotent upload = %d %#v", code, upAgain)
	}

	// v2：a 修改、b 删除、c 不变、d 新增 → 显式 version=v2
	v2Payload := tarGzBytes(t, map[string]string{
		"a.txt":     "one-changed",
		"sub/c.txt": "three",
		"d.txt":     "four",
	})
	code, up2 := uploadTar(t, ts.URL, "demo", "v2", "v2 notes", "rules.tar.gz", v2Payload, "admintok")
	if code != 200 || up2["created"] != true || up2["version"] != "v2" {
		t.Fatalf("upload v2 = %d %#v", code, up2)
	}
	// 增量包
	code, incrResp := doJSONReq(t, http.MethodGet,
		ts.URL+"/api/v1/channels/demo/packages?version=v2&kind=incremental&since="+v1, "readtok", nil)
	if code != 200 {
		t.Fatalf("incremental packages = %d %#v", code, incrResp)
	}
	incrPkgs := incrResp["packages"].([]any)
	if len(incrPkgs) != 1 || incrPkgs[0].(map[string]any)["base_version"] != v1 {
		t.Fatalf("incremental packages = %#v", incrPkgs)
	}
	code, rawIncr := doReq(t, http.MethodGet,
		ts.URL+"/api/v1/channels/demo/download?version=v2&kind=incremental&since="+v1, "readtok", "", nil)
	if code != 200 {
		t.Fatalf("download incremental = %d", code)
	}
	incrPath := filepath.Join(t.TempDir(), "incr.tar.gz")
	if err := os.WriteFile(incrPath, rawIncr, 0o644); err != nil {
		t.Fatal(err)
	}
	incrManifest, err := ReadPackageManifest(incrPath)
	if err != nil || incrManifest["kind"] != "incremental" {
		t.Fatalf("incr manifest = %#v err=%v", incrManifest, err)
	}
	deletes := incrManifest["deletes"].([]any)
	if len(deletes) != 1 || deletes[0] != "b.txt" {
		t.Fatalf("incremental deletes = %#v", deletes)
	}
	var changedPaths []string
	for _, f := range incrManifest["files"].([]any) {
		changedPaths = append(changedPaths, f.(map[string]any)["path"].(string))
	}
	if strings.Join(changedPaths, ",") != "a.txt,d.txt" {
		t.Fatalf("incremental changed files = %v", changedPaths)
	}

	// 缺少 since → 400
	code, _ = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels/demo/packages?version=v2&kind=incremental", "readtok", nil)
	if code != 400 {
		t.Fatalf("incremental without since = %d, want 400", code)
	}
	// 版本不存在 → 404
	code, _ = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels/demo/latest?x=1", "readtok", nil)
	if code != 200 {
		t.Fatalf("latest = %d", code)
	}
	code, _ = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels/nope/latest", "readtok", nil)
	if code != 404 {
		t.Fatalf("unknown channel = %d, want 404", code)
	}
	// 显式重复版本（不同内容）→ 409
	otherPayload := tarGzBytes(t, map[string]string{"z.txt": "zzz"})
	code, _ = uploadTar(t, ts.URL, "demo", "v2", "", "rules.tar.gz", otherPayload, "admintok")
	if code != 409 {
		t.Fatalf("duplicate version = %d, want 409", code)
	}
}

func TestUploadValidationAndPathTraversal(t *testing.T) {
	ts, _, _, _ := newTestEnv(t, nil)

	// 路径穿越
	evil := tarGzBytes(t, map[string]string{"../evil.txt": "x"})
	code, _ := uploadTar(t, ts.URL, "evilchan", "", "", "evil.tar.gz", evil, "admintok")
	if code != 400 {
		t.Fatalf("path traversal upload = %d, want 400", code)
	}
	// 绝对路径
	abs := tarGzBytes(t, map[string]string{"/etc/passwd": "x"})
	code, _ = uploadTar(t, ts.URL, "evilchan", "", "", "evil.tar.gz", abs, "admintok")
	if code != 400 {
		t.Fatalf("absolute path upload = %d, want 400", code)
	}
	// 不支持的格式
	code, body := uploadTar(t, ts.URL, "demo2", "", "", "rules.txt", []byte("not archive"), "admintok")
	if code != 400 || !strings.Contains(fmt.Sprint(body["detail"]), "仅支持") {
		t.Fatalf("unsupported ext = %d %#v", code, body)
	}
	// 空包（压缩包内无文件）
	empty := tarGzBytes(t, map[string]string{})
	code, body = uploadTar(t, ts.URL, "demo3", "", "", "empty.tar.gz", empty, "admintok")
	if code != 400 || !strings.Contains(fmt.Sprint(body["detail"]), "上传包为空") {
		t.Fatalf("empty archive = %d %#v", code, body)
	}
	// 通道名校验
	code, _ = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels", "admintok",
		map[string]any{"name": "bad name", "kind": "upload"})
	if code != 400 {
		t.Fatalf("bad channel name = %d, want 400", code)
	}
	// 重复通道
	code, _ = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels", "admintok",
		map[string]any{"name": "dup", "kind": "upload"})
	if code != 200 {
		t.Fatalf("create dup = %d", code)
	}
	code, _ = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels", "admintok",
		map[string]any{"name": "dup", "kind": "upload"})
	if code != 409 {
		t.Fatalf("duplicate channel = %d, want 409", code)
	}
	// kind 非法
	code, _ = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels", "admintok",
		map[string]any{"name": "badkind", "kind": "weird"})
	if code != 400 {
		t.Fatalf("bad kind = %d, want 400", code)
	}
}

func TestUploadOverLimitReturns413(t *testing.T) {
	ts, _, _, _ := newTestEnv(t, func(cfg *Config) { cfg.MaxUploadMB = 1 })
	big := bytes.Repeat([]byte("x"), 1024*1024+10)
	code, body := uploadTar(t, ts.URL, "toobig", "", "", "big.tar.gz", big, "admintok")
	if code != http.StatusRequestEntityTooLarge || !strings.Contains(fmt.Sprint(body["detail"]), "上限") {
		t.Fatalf("oversized upload = %d %#v", code, body)
	}
}

func TestChannelPatchDeleteAndSyncRules(t *testing.T) {
	ts, _, store, _ := newTestEnv(t, nil)

	// patch sync 通道 upstream 与 description
	code, body := doJSONReq(t, http.MethodPatch, ts.URL+"/api/v1/channels/platform", "admintok",
		map[string]any{"upstream": map[string]any{"type": "platform", "sources": []string{"kev"}}, "description": "d2"})
	if code != 200 {
		t.Fatalf("patch platform = %d %#v", code, body)
	}
	ch := body["channel"].(map[string]any)
	if ch["description"] != "d2" || !strings.Contains(ch["upstream"].(string), "kev") {
		t.Fatalf("patched channel = %#v", ch)
	}
	// upload 通道不能设置非空 upstream
	code, body = doJSONReq(t, http.MethodPatch, ts.URL+"/api/v1/channels/trivy-db", "admintok",
		map[string]any{"upstream": map[string]any{"type": "x"}})
	if code != 400 || !strings.Contains(fmt.Sprint(body["detail"]), "upload") {
		t.Fatalf("patch upload upstream = %d %#v", code, body)
	}
	// 不存在的通道 patch → 404
	code, _ = doJSONReq(t, http.MethodPatch, ts.URL+"/api/v1/channels/nope", "admintok", map[string]any{})
	if code != 404 {
		t.Fatalf("patch unknown = %d, want 404", code)
	}
	// 删除自建通道（可重复删除→404）
	code, _ = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels", "admintok",
		map[string]any{"name": "custom", "kind": "upload"})
	if code != 200 {
		t.Fatalf("create custom = %d", code)
	}
	code, body = doJSONReq(t, http.MethodDelete, ts.URL+"/api/v1/channels/custom", "admintok", nil)
	if code != 200 || body["deleted"] != "custom" {
		t.Fatalf("delete custom = %d %#v", code, body)
	}
	code, _ = doJSONReq(t, http.MethodDelete, ts.URL+"/api/v1/channels/custom", "admintok", nil)
	if code != 404 {
		t.Fatalf("delete again = %d, want 404", code)
	}
	// sync 规则：upload 通道拒绝
	code, body = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels/trivy-db/sync", "admintok", nil)
	if code != 400 || !strings.Contains(fmt.Sprint(body["detail"]), "upload") {
		t.Fatalf("sync upload channel = %d %#v", code, body)
	}
	// 本地文件源 + sync 型通道（url-files，避免真实公网依赖）
	fileSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"rules":["r1"]}`))
	}))
	defer fileSrv.Close()
	code, body = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels", "admintok", map[string]any{
		"name": "syncsrc", "kind": "sync",
		"upstream": map[string]any{"type": "url-files", "files": []any{
			map[string]any{"url": fileSrv.URL + "/rules.json", "path": "rules.json"},
		}},
	})
	if code != 200 {
		t.Fatalf("create sync channel = %d %#v", code, body)
	}
	// 运行中任务存在 → 409 防重入
	runningID, err := store.CreateJob("syncsrc", "sync")
	if err != nil {
		t.Fatal(err)
	}
	code, body = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels/syncsrc/sync", "admintok", nil)
	if code != 409 || !strings.Contains(fmt.Sprint(body["detail"]), "已有同步任务") {
		t.Fatalf("sync reentry = %d %#v", code, body)
	}
	_ = store.FinishJob(runningID, "done", "ok")

	code, body = doJSONReq(t, http.MethodPost, ts.URL+"/api/v1/channels/syncsrc/sync", "admintok", nil)
	if code != 200 || body["executor"] != "thread" {
		t.Fatalf("trigger sync = %d %#v", code, body)
	}
	jobID := int64(body["job_id"].(float64))
	deadline := time.Now().Add(5 * time.Second)
	var job map[string]any
	for {
		code, jr := doJSONReq(t, http.MethodGet, fmt.Sprintf("%s/api/v1/jobs/%d", ts.URL, jobID), "readtok", nil)
		if code == 200 {
			job = jr["job"].(map[string]any)
			if st := job["status"]; st == "done" || st == "done_with_errors" || st == "failed" {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("job did not finish: %#v", jr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job["status"] != "done" || !strings.Contains(job["detail"].(string), "拉取 1 个文件") {
		t.Fatalf("sync job = %#v", job)
	}
	// latest/manifest 含同步产物
	code, latest := doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/channels/syncsrc/latest", "readtok", nil)
	if code != 200 {
		t.Fatalf("latest after sync = %d %#v", code, latest)
	}
	manifestMap := latest["detail"].(map[string]any)["manifest"].(map[string]any)
	if len(manifestMap["files"].([]any)) != 1 {
		t.Fatalf("manifest after sync = %#v", manifestMap)
	}
	// 任务历史
	code, list := doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/jobs?channel=syncsrc&limit=10", "readtok", nil)
	if code != 200 || len(list["jobs"].([]any)) < 2 {
		t.Fatalf("jobs list = %d %#v", code, list)
	}
	code, _ = doJSONReq(t, http.MethodGet, ts.URL+"/api/v1/jobs/999999", "readtok", nil)
	if code != 404 {
		t.Fatalf("unknown job = %d, want 404", code)
	}
}

func TestStaleRunningJobLazilyFailed(t *testing.T) {
	ts, _, store, _ := newTestEnv(t, func(cfg *Config) { cfg.JobStaleSeconds = 60 })
	jobID, err := store.CreateJob("osv", "sync")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec("UPDATE jobs SET started_at=datetime('now','-2 hours') WHERE id=?", jobID); err != nil {
		t.Fatal(err)
	}
	code, body := doJSONReq(t, http.MethodGet, fmt.Sprintf("%s/api/v1/jobs/%d", ts.URL, jobID), "readtok", nil)
	if code != 200 {
		t.Fatalf("get stale job = %d %#v", code, body)
	}
	job := body["job"].(map[string]any)
	if job["status"] != "failed" || !strings.Contains(job["detail"].(string), "僵死") {
		t.Fatalf("stale job = %#v", job)
	}
}

func TestPublisherIdempotentConflictAndPrune(t *testing.T) {
	cfg := Config{DataDir: t.TempDir(), KeepVersions: 2, MaxUploadMB: 10, JobStaleSeconds: 60, Version: "test"}
	cfg.EnsureDirs()
	store, err := NewStore(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.CreateChannel("chan", "upload", "{}", ""); err != nil {
		t.Fatal(err)
	}
	pub := NewPublisher(store, cfg)

	makeSrc := func(content string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	res, err := pub.PublishFromDir("chan", makeSrc("v1"), "n1", "", false)
	if err != nil || res["created"] != true || res["version"] == "" {
		t.Fatalf("publish v1 = %#v err=%v", res, err)
	}
	vAuto := res["version"].(string)
	// 相同内容再次发布（即使指定 version）：幂等返回同一版本（内容哈希相同）
	res, err = pub.PublishFromDir("chan", makeSrc("v1"), "", "v-ignored", false)
	if err != nil || res["created"] != false || res["version"] != vAuto {
		t.Fatalf("idempotent publish = %#v err=%v", res, err)
	}
	// 显式重复版本（不同内容）→ 错误
	if _, err := pub.PublishFromDir("chan", makeSrc("v1-different"), "", vAuto, false); err == nil ||
		!strings.Contains(err.Error(), "版本已存在") {
		t.Fatalf("duplicate version err = %v", err)
	}
	// 发布 v2、v3（KeepVersions=2 → 最早版本 vAuto 被清理）
	if _, err := pub.PublishFromDir("chan", makeSrc("v2"), "", "v2", false); err != nil {
		t.Fatalf("publish v2: %v", err)
	}
	if _, err := pub.PublishFromDir("chan", makeSrc("v3"), "", "v3", false); err != nil {
		t.Fatalf("publish v3: %v", err)
	}
	versions, err := store.ListVersions("chan", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0].Version != "v3" || versions[1].Version != "v2" {
		t.Fatalf("versions after prune = %#v", versions)
	}
	if _, err := os.Stat(pub.VersionDir("chan", "v1")); !os.IsNotExist(err) {
		t.Fatalf("pruned version dir still exists: %v", err)
	}
	if _, found, _ := store.GetVersion("chan", "v1"); found {
		t.Fatalf("pruned version row still exists")
	}
}

func TestPackagingFullAndIncrementalRoundtrip(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "b.txt"), []byte("beta"), 0o644); err != nil {
		t.Fatal(err)
	}
	files, total, err := ComputeManifest(src)
	if err != nil || len(files) != 2 || total != 9 {
		t.Fatalf("ComputeManifest = %v total=%d err=%v", files, total, err)
	}
	out := filepath.Join(t.TempDir(), "full-v1.tar.gz")
	pkg, err := BuildFullPackage(src, out, "ch", "v1", "notes")
	if err != nil {
		t.Fatalf("BuildFullPackage: %v", err)
	}
	manifest, err := ReadPackageManifest(out)
	if err != nil || manifest["kind"] != "full" || manifest["channel"] != "ch" || manifest["version"] != "v1" {
		t.Fatalf("full manifest = %#v err=%v", manifest, err)
	}
	if _, hasFull := manifest["full_package"]; hasFull {
		t.Fatalf("manifest inside tar must not include full_package")
	}
	if pkg["sha256"] == "" || pkg["size"].(int64) <= 0 {
		t.Fatalf("pkg = %#v", pkg)
	}

	// 增量：base={a:alpha,b:beta}; target={a:alpha2,c:gamma} → changed a,c; deletes b
	baseDir := t.TempDir()
	targetDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(baseDir, "a.txt"), []byte("alpha"), 0o644)
	_ = os.WriteFile(filepath.Join(baseDir, "b.txt"), []byte("beta"), 0o644)
	_ = os.WriteFile(filepath.Join(targetDir, "a.txt"), []byte("alpha2"), 0o644)
	_ = os.WriteFile(filepath.Join(targetDir, "c.txt"), []byte("gamma"), 0o644)
	baseFiles, _, _ := ComputeManifest(baseDir)
	targetFiles, _, _ := ComputeManifest(targetDir)
	changed, deletes := DiffManifests(baseFiles, targetFiles)
	if len(changed) != 2 || len(deletes) != 1 || deletes[0] != "b.txt" {
		t.Fatalf("diff = %v deletes=%v", changed, deletes)
	}
	incrOut := filepath.Join(t.TempDir(), "incr.tar.gz")
	incrPkg, err := BuildIncrementalPackage(baseDir, targetDir, incrOut, "ch", "v2", "v1")
	if err != nil {
		t.Fatalf("BuildIncrementalPackage: %v", err)
	}
	incrManifest, err := ReadPackageManifest(incrOut)
	if err != nil || incrManifest["kind"] != "incremental" || incrManifest["base_version"] != "v1" {
		t.Fatalf("incr manifest = %#v err=%v", incrManifest, err)
	}
	if incrPkg["sha256"] == "" {
		t.Fatalf("incr pkg missing sha")
	}
}
