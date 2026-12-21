package configstore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportFromURL_DisablesAIAndPreservesOtherKeys(t *testing.T) {
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/internal/system/config" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("X-Internal-Token") != "tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{
			"jwtExpiry": 24, "scanTimeout": 300,
			"ai_enabled": true, "llm_enabled": true, "ai_model_path": "/models/fine-tuned",
			"llm_api_key": "sk-secret", "custom_rule_dirs": [{"path": "/app/data/custom-rules"}]
		}`))
	}))
	defer legacy.Close()

	out := filepath.Join(t.TempDir(), "sub", "system_config.json")
	res, err := ImportFromURL(context.Background(), legacy.Client(), legacy.URL, "tok", out, true)
	if err != nil {
		t.Fatalf("导入失败: %v", err)
	}
	if !res.DisabledAI || res.Path != out || res.Keys != 7 {
		t.Errorf("导入结果不符: %+v", res)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["ai_enabled"] != false || got["llm_enabled"] != false {
		t.Errorf("disableAI 未生效: ai_enabled=%v llm_enabled=%v", got["ai_enabled"], got["llm_enabled"])
	}
	// 其它键原样保留（模型路径/密钥/自定义规则目录等由管理员后续自行调整）
	if got["ai_model_path"] != "/models/fine-tuned" || got["llm_api_key"] != "sk-secret" {
		t.Errorf("其它 AI 配置键应保留: %v", got)
	}
	if _, ok := got["custom_rule_dirs"]; !ok {
		t.Errorf("custom_rule_dirs 应保留: %v", got)
	}
	// 导入后的文件可被 Store 正常加载
	store, err := New(out)
	if err != nil {
		t.Fatalf("导入后的配置文件应可被 configstore 加载: %v", err)
	}
	if store.Get()["ai_enabled"] != false {
		t.Errorf("Store 读取 ai_enabled = %v", store.Get()["ai_enabled"])
	}
}

func TestImportFromURL_PreserveAIFlagWhenNotDisabling(t *testing.T) {
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ai_enabled": true, "llm_enabled": true}`))
	}))
	defer legacy.Close()
	out := filepath.Join(t.TempDir(), "system_config.json")
	res, err := ImportFromURL(context.Background(), legacy.Client(), legacy.URL+"/", "tok", out, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.DisabledAI {
		t.Error("disableAI=false 时不应标记 DisabledAI")
	}
	raw, _ := os.ReadFile(out)
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	if got["ai_enabled"] != true || got["llm_enabled"] != true {
		t.Errorf("disableAI=false 时应保留原值: %v", got)
	}
}

func TestImportFromURL_Errors(t *testing.T) {
	if _, err := ImportFromURL(context.Background(), nil, "", "tok", "x.json", true); err == nil || !strings.Contains(err.Error(), "地址不能为空") {
		t.Errorf("空地址应报错: %v", err)
	}
	if _, err := ImportFromURL(context.Background(), nil, "http://x", "tok", "", true); err == nil || !strings.Contains(err.Error(), "路径不能为空") {
		t.Errorf("空输出路径应报错: %v", err)
	}
	// 401
	s401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"detail":"内部调用凭据无效"}`))
	}))
	defer s401.Close()
	if _, err := ImportFromURL(context.Background(), s401.Client(), s401.URL, "bad", filepath.Join(t.TempDir(), "c.json"), true); err == nil || !strings.Contains(err.Error(), "返回 401") {
		t.Errorf("401 应报错: %v", err)
	}
	// 非 JSON
	sBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-json"))
	}))
	defer sBad.Close()
	if _, err := ImportFromURL(context.Background(), sBad.Client(), sBad.URL, "tok", filepath.Join(t.TempDir(), "c.json"), true); err == nil || !strings.Contains(err.Error(), "不是合法 JSON") {
		t.Errorf("非法 JSON 应报错: %v", err)
	}
	// 连接失败
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	if _, err := ImportFromURL(context.Background(), &http.Client{}, closedURL, "tok", filepath.Join(t.TempDir(), "c.json"), true); err == nil || !strings.Contains(err.Error(), "读取旧扫描服务配置失败") {
		t.Errorf("连接失败应报错: %v", err)
	}
}
