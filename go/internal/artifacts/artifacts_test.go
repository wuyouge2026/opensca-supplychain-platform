package artifacts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLocalStore_RoundTrip(t *testing.T) {
	root := t.TempDir()
	store, err := NewLocalStore(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "b.json"), []byte(`{"b":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "a.json"), []byte(`{"a":1}`), 0o644); err != nil {
		t.Fatal(err)
	}

	uploaded, err := store.UploadDirectory(ctx, srcDir, "/scans/1/")
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, obj := range uploaded {
		keys = append(keys, obj.Key)
	}
	sort.Strings(keys)
	want := []string{"scans/1/b.json", "scans/1/sub/a.json"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	for _, obj := range uploaded {
		if obj.ContentType != "application/json" || obj.Size == 0 {
			t.Errorf("对象元数据不符: %+v", obj)
		}
	}

	dest := filepath.Join(t.TempDir(), "downloaded.json")
	if err := store.DownloadFile(ctx, "scans/1/sub/a.json", dest); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != `{"a":1}` {
		t.Errorf("下载内容不符: %q", got)
	}
	if err := store.DownloadFile(ctx, "scans/1/missing.json", dest); err == nil {
		t.Error("不存在的对象应报错")
	}
}

func TestLocalStore_KeyTraversalStaysInsideRoot(t *testing.T) {
	root := t.TempDir()
	store, err := NewLocalStore(root)
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "x.txt")
	if err := os.WriteFile(src, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	obj, err := store.UploadFile(context.Background(), src, "../../escape.txt", "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	if obj.Key != "../../escape.txt" {
		t.Errorf("key 应原样返回: %q", obj.Key)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); err == nil {
		t.Fatal("文件被写到存储根目录之外")
	}
	if _, err := os.Stat(filepath.Join(root, "escape.txt")); err != nil {
		t.Errorf("文件应落在存储根目录内: %v", err)
	}
	if _, err := store.UploadFile(context.Background(), src, "", "text/plain"); err == nil {
		t.Error("空 object_key 应报错")
	}
}

func TestMinioStore_SigV4UploadDownload(t *testing.T) {
	var mu sync.Mutex
	calls := []string{}
	var gotAuth, gotDate, gotSha, gotContentType string
	var gotBody []byte
	var gotPath string
	bucketCreated := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method+" "+r.URL.EscapedPath())
		if r.Method == http.MethodHead && r.URL.Path == "/"+"opensca-artifacts" {
			if !bucketCreated {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodPut && r.URL.Path == "/opensca-artifacts" {
			bucketCreated = true
			w.WriteHeader(http.StatusOK)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ak/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotDate = r.Header.Get("X-Amz-Date")
		gotSha = r.Header.Get("X-Amz-Content-Sha256")
		gotContentType = r.Header.Get("Content-Type")
		gotPath = r.URL.EscapedPath()
		body, _ := io.ReadAll(r.Body)
		gotBody = body
		switch r.Method {
		case http.MethodPut:
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	store, err := NewMinioStore(server.URL, "ak", "sk", "opensca-artifacts", false)
	if err != nil {
		t.Fatal(err)
	}
	store.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

	src := filepath.Join(t.TempDir(), "report 1.json")
	payload := []byte(`{"findings":[]}`)
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	obj, err := store.UploadFile(context.Background(), src, "scans/1/report 1.json", "application/json")
	if err != nil {
		t.Fatalf("上传失败: %v", err)
	}
	if obj.Key != "scans/1/report 1.json" || obj.Size != int64(len(payload)) || obj.ContentType != "application/json" {
		t.Errorf("返回对象不符: %+v", obj)
	}
	sum := sha256.Sum256(payload)
	if gotSha != hex.EncodeToString(sum[:]) {
		t.Errorf("payload sha = %s, want %s", gotSha, hex.EncodeToString(sum[:]))
	}
	if gotDate != "20260102T030405Z" {
		t.Errorf("X-Amz-Date = %q", gotDate)
	}
	if gotPath != "/opensca-artifacts/scans/1/report%201.json" {
		t.Errorf("请求路径编码不符: %q", gotPath)
	}
	if !strings.Contains(gotAuth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date") ||
		!strings.Contains(gotAuth, "/20260102/us-east-1/s3/aws4_request") ||
		!strings.Contains(gotAuth, "Signature=") {
		t.Errorf("Authorization 不完整: %q", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q", gotContentType)
	}
	if string(gotBody) != string(payload) {
		t.Errorf("上传 body 不符: %q", gotBody)
	}

	dest := filepath.Join(t.TempDir(), "dl.json")
	if err := store.DownloadFile(context.Background(), "scans/1/report 1.json", dest); err != nil {
		t.Fatalf("下载失败: %v", err)
	}
	data, _ := os.ReadFile(dest)
	if string(data) != `{"ok":true}` {
		t.Errorf("下载内容不符: %q", data)
	}
	// 桶创建只应发生一次（后续上传/下载 HEAD 返回 200）
	headCount := 0
	for _, c := range calls {
		if c == "HEAD /opensca-artifacts" {
			headCount++
		}
	}
	if headCount != 2 {
		t.Errorf("HEAD bucket 调用次数 = %d, want 2: %v", headCount, calls)
	}
}

func TestMinioStore_ErrorStatuses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<Error><Code>NoSuchKey</Code></Error>"))
		case http.MethodPut:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
		}
	}))
	defer server.Close()
	store, err := NewMinioStore(server.URL, "ak", "sk", "b", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DownloadFile(context.Background(), "missing", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "下载对象失败") {
		t.Errorf("下载 404 应返回明确错误: %v", err)
	}
	src := filepath.Join(t.TempDir(), "f.json")
	os.WriteFile(src, []byte("{}"), 0o644)
	if _, err := store.UploadFile(context.Background(), src, "k.json", ""); err == nil || !strings.Contains(err.Error(), "上传对象失败") {
		t.Errorf("上传 500 应返回明确错误: %v", err)
	}
}

func TestMinioStore_InvalidConfig(t *testing.T) {
	if _, err := NewMinioStore("", "a", "b", "c", false); err == nil {
		t.Error("空 endpoint 应报错")
	}
	if _, err := NewMinioStore("http://minio:9000", "a", "b", "", false); err == nil {
		t.Error("空 bucket 应报错")
	}
	store, err := NewMinioStore("https://minio.example.com", "a", "b", "c", false)
	if err != nil {
		t.Fatal(err)
	}
	if store.BaseURL != "https://minio.example.com" {
		t.Errorf("endpoint 自带 scheme 时应以其为准: %q", store.BaseURL)
	}
}

func TestAWSURIEncode(t *testing.T) {
	if got := awsURIEncode("a b/c~d"); got != "a%20b%2Fc~d" {
		t.Errorf("awsURIEncode = %q", got)
	}
	if got := awsURIEncodePath("scans/1/report 1.json"); got != "scans/1/report%201.json" {
		t.Errorf("awsURIEncodePath = %q", got)
	}
}
