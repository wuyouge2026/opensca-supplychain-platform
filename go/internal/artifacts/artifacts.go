// Package artifacts 提供扫描输入/输出对象存储（与 Python service/artifacts.py 同契约）：
// MINIO_ENDPOINT 配置时走 S3 兼容协议（AWS SigV4，纯 stdlib 实现），否则回落到
// 本地目录存储（OPENSCA_ARTIFACTS_DIR，默认 ./artifacts）。
package artifacts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Object 是已存储对象的元数据（对应 Python ArtifactObject.to_dict）。
type Object struct {
	Key         string `json:"key"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
}

// Store 是对象存储接口（DownloadFile / UploadFile / UploadDirectory）。
type Store interface {
	DownloadFile(ctx context.Context, objectKey, destPath string) error
	UploadFile(ctx context.Context, filePath, objectKey, contentType string) (Object, error)
	UploadDirectory(ctx context.Context, directory, prefix string) ([]Object, error)
}

// uploadDirectory 是 Store 实现的公共目录上传逻辑（按相对路径排序，与 Python 一致）。
func uploadDirectory(ctx context.Context, store Store, directory, prefix string) ([]Object, error) {
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return []Object{}, nil
	}
	type entry struct {
		abs string
		rel string
	}
	files := []entry{}
	err = filepath.WalkDir(directory, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(directory, path)
		if relErr != nil {
			return relErr
		}
		files = append(files, entry{abs: path, rel: filepath.ToSlash(rel)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	uploaded := make([]Object, 0, len(files))
	for _, f := range files {
		key := strings.Trim(strings.TrimSpace(prefix), "/")
		if key != "" {
			key += "/" + f.rel
		} else {
			key = f.rel
		}
		obj, err := store.UploadFile(ctx, f.abs, key, "")
		if err != nil {
			return uploaded, err
		}
		uploaded = append(uploaded, obj)
	}
	return uploaded, nil
}

// ContentTypeFor 按扩展名猜测 content-type（与 Python mimetypes 常用结果一致）。
func ContentTypeFor(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return "application/json"
	case ".html", ".htm":
		return "text/html"
	case ".pdf":
		return "application/pdf"
	case ".xml":
		return "application/xml"
	case ".txt", ".log":
		return "text/plain"
	case ".zip":
		return "application/zip"
	case ".gz", ".tgz":
		return "application/gzip"
	default:
		return "application/octet-stream"
	}
}

// ---- 本地目录存储 ----

// LocalStore 是文件系统对象存储（对应 Python LocalArtifactStore）。
type LocalStore struct {
	root string
}

// NewLocalStore 创建本地对象存储，根目录不存在时自动创建。
func NewLocalStore(root string) (*LocalStore, error) {
	if strings.TrimSpace(root) == "" {
		root = "./artifacts"
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, err
	}
	return &LocalStore{root: abs}, nil
}

// Root 返回存储根目录（测试/诊断用）。
func (s *LocalStore) Root() string { return s.root }

func (s *LocalStore) pathFor(objectKey string) (string, error) {
	parts := []string{}
	for _, part := range strings.Split(strings.ReplaceAll(objectKey, "\\", "/"), "/") {
		if part == "" || part == "." || part == ".." {
			continue
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("object_key 不能为空")
	}
	target := filepath.Join(append([]string{s.root}, parts...)...)
	// 防越界（与 Python 过滤 .. 等价，再做一次前缀校验）
	rel, err := filepath.Rel(s.root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("object_key 越界: %s", objectKey)
	}
	return target, nil
}

// DownloadFile 实现 Store。
func (s *LocalStore) DownloadFile(ctx context.Context, objectKey, destPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	source, err := s.pathFor(objectKey)
	if err != nil {
		return err
	}
	info, err := os.Stat(source)
	if err != nil || info.IsDir() {
		return fmt.Errorf("Artifact object not found: %s", objectKey)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	return copyFile(source, destPath)
}

// UploadFile 实现 Store。
func (s *LocalStore) UploadFile(ctx context.Context, filePath, objectKey, contentType string) (Object, error) {
	if err := ctx.Err(); err != nil {
		return Object{}, err
	}
	info, err := os.Stat(filePath)
	if err != nil || info.IsDir() {
		return Object{}, fmt.Errorf("文件不存在: %s", filePath)
	}
	target, err := s.pathFor(objectKey)
	if err != nil {
		return Object{}, err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return Object{}, err
	}
	if err := copyFile(filePath, target); err != nil {
		return Object{}, err
	}
	ct := contentType
	if ct == "" {
		ct = ContentTypeFor(filePath)
	}
	return Object{Key: objectKey, Size: info.Size(), ContentType: ct}, nil
}

// UploadDirectory 实现 Store。
func (s *LocalStore) UploadDirectory(ctx context.Context, directory, prefix string) ([]Object, error) {
	return uploadDirectory(ctx, s, directory, prefix)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// ---- MinIO / S3 兼容存储 ----

// MinioStore 通过 S3 兼容 HTTP API 访问 MinIO（AWS SigV4）。
type MinioStore struct {
	BaseURL    string // 例如 http://minio:9000
	AccessKey  string
	SecretKey  string
	Bucket     string
	Region     string
	HTTPClient *http.Client
	Now        func() time.Time
}

// NewMinioStore 根据 endpoint/secure 创建 MinIO 存储。
func NewMinioStore(endpoint, accessKey, secretKey, bucket string, secure bool) (*MinioStore, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil, fmt.Errorf("MINIO_ENDPOINT 不能为空")
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("MINIO_ENDPOINT 非法: %q", endpoint)
		}
		scheme = u.Scheme
		endpoint = u.Host
	}
	if strings.TrimSpace(bucket) == "" {
		return nil, fmt.Errorf("MINIO_BUCKET 不能为空")
	}
	region := strings.TrimSpace(os.Getenv("MINIO_REGION"))
	if region == "" {
		region = "us-east-1"
	}
	return &MinioStore{
		BaseURL:    scheme + "://" + strings.TrimRight(endpoint, "/"),
		AccessKey:  accessKey,
		SecretKey:  secretKey,
		Bucket:     bucket,
		Region:     region,
		HTTPClient: &http.Client{Timeout: 5 * time.Minute},
		Now:        time.Now,
	}, nil
}

func (s *MinioStore) client() *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient
	}
	return http.DefaultClient
}

func (s *MinioStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// ensureBucket 在桶不存在时创建（HEAD 404 → PUT /bucket；409 视为已存在）。
func (s *MinioStore) ensureBucket(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, s.BaseURL+"/"+awsURIEncode(s.Bucket), nil)
	if err != nil {
		return err
	}
	resp, err := s.do(req, nil)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
		return fmt.Errorf("检查存储桶失败: status=%d", resp.StatusCode)
	}
	// 桶不存在（或 HEAD 被拒）→ 尝试创建
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, s.BaseURL+"/"+awsURIEncode(s.Bucket), nil)
	if err != nil {
		return err
	}
	putResp, err := s.do(putReq, []byte{})
	if err != nil {
		return err
	}
	defer putResp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(putResp.Body, 2048))
	if putResp.StatusCode == http.StatusOK || putResp.StatusCode == http.StatusConflict {
		return nil
	}
	return fmt.Errorf("创建存储桶失败: status=%d body=%s", putResp.StatusCode, strings.TrimSpace(string(body)))
}

func (s *MinioStore) objectURL(objectKey string) string {
	key := strings.TrimLeft(strings.ReplaceAll(objectKey, "\\", "/"), "/")
	return s.BaseURL + "/" + awsURIEncode(s.Bucket) + "/" + awsURIEncodePath(key)
}

// do 为请求补上 SigV4 头并发送；body 非 nil 时作为请求体（payload hash 预先计算）。
func (s *MinioStore) do(req *http.Request, body []byte) (*http.Response, error) {
	if body == nil {
		body = []byte{}
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	payloadHash := sha256Hex(body)
	now := s.now()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	req.Header.Set("Host", req.Host)

	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := "host:" + req.Host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	canonicalRequest := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")
	scope := dateStamp + "/" + s.Region + "/s3/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	signingKey := hmacSHA256([]byte("AWS4"+s.SecretKey), dateStamp)
	signingKey = hmacSHA256(signingKey, s.Region)
	signingKey = hmacSHA256(signingKey, "s3")
	signingKey = hmacSHA256(signingKey, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.AccessKey, scope, signedHeaders, signature))
	return s.client().Do(req)
}

// DownloadFile 实现 Store（GET object）。
func (s *MinioStore) DownloadFile(ctx context.Context, objectKey, destPath string) error {
	if err := s.ensureBucket(ctx); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL(objectKey), nil)
	if err != nil {
		return err
	}
	resp, err := s.do(req, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("下载对象失败 %s: status=%d body=%s", objectKey, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	tmp := destPath + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, destPath)
}

// UploadFile 实现 Store（PUT object）。
func (s *MinioStore) UploadFile(ctx context.Context, filePath, objectKey, contentType string) (Object, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return Object{}, err
	}
	if err := s.ensureBucket(ctx); err != nil {
		return Object{}, err
	}
	ct := contentType
	if ct == "" {
		ct = ContentTypeFor(filePath)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.objectURL(objectKey), nil)
	if err != nil {
		return Object{}, err
	}
	req.Header.Set("Content-Type", ct)
	resp, err := s.do(req, data)
	if err != nil {
		return Object{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return Object{}, fmt.Errorf("上传对象失败 %s: status=%d body=%s", objectKey, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return Object{Key: objectKey, Size: int64(len(data)), ContentType: ct}, nil
}

// UploadDirectory 实现 Store。
func (s *MinioStore) UploadDirectory(ctx context.Context, directory, prefix string) ([]Object, error) {
	return uploadDirectory(ctx, s, directory, prefix)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

// awsURIEncode 按 AWS SigV4 规则编码单个路径段（不编码 '/'，其余 RFC3986 非保留字符编码）。
func awsURIEncode(value string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func awsURIEncodePath(path string) string {
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		segments[i] = awsURIEncode(seg)
	}
	return strings.Join(segments, "/")
}

// FromEnv 按环境变量创建对象存储：MINIO_ENDPOINT 优先，否则本地目录
// OPENSCA_ARTIFACTS_DIR（默认 ./artifacts）。返回值第二项为描述（日志用）。
func FromEnv() (Store, string, error) {
	endpoint := strings.TrimSpace(os.Getenv("MINIO_ENDPOINT"))
	if endpoint != "" {
		access := strings.TrimSpace(os.Getenv("MINIO_ACCESS_KEY"))
		if access == "" {
			access = "opensca"
		}
		secret := os.Getenv("MINIO_SECRET_KEY")
		if secret == "" {
			secret = "opensca_minio_2026"
		}
		bucket := strings.TrimSpace(os.Getenv("MINIO_BUCKET"))
		if bucket == "" {
			bucket = "opensca-artifacts"
		}
		secure, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv("MINIO_SECURE")))
		store, err := NewMinioStore(endpoint, access, secret, bucket, secure)
		if err != nil {
			return nil, "", err
		}
		return store, fmt.Sprintf("MinIO endpoint=%s bucket=%s", endpoint, bucket), nil
	}
	root := strings.TrimSpace(os.Getenv("OPENSCA_ARTIFACTS_DIR"))
	if root == "" {
		root = "./artifacts"
	}
	store, err := NewLocalStore(root)
	if err != nil {
		return nil, "", err
	}
	return store, fmt.Sprintf("local directory=%s", root), nil
}
