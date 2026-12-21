package registrycfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStore_UpsertListMaskReloadDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry_configs.json")
	store, err := New(path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if list, err := store.List(); err != nil || len(list) != 0 {
		t.Fatalf("initial List = %v, err=%v", list, err)
	}
	enabled := true
	interval := 12
	id, err := store.Upsert(Input{
		Name:              "Internal Nexus",
		RegistryType:      "nexus",
		URL:               "http://nexus.internal",
		Username:          "scanner",
		Password:          "secret-password",
		Token:             "secret-token",
		Repository:        "maven-releases",
		Enabled:           &enabled,
		ScanIntervalHours: &interval,
	})
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if id != "internal-nexus" {
		t.Fatalf("id = %q, want internal-nexus", id)
	}
	// 文件权限必须为 0600，且原始文件含凭据（供执行侧使用）。
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o, want 600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "secret-password") {
		t.Fatal("stored file missing credentials for executor")
	}
	// 列表必须脱敏。
	list, err := store.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %v, err=%v", list, err)
	}
	if list[0].Password != "" || list[0].Token != "" {
		t.Fatalf("List leaked credentials: %+v", list[0])
	}
	if list[0].ScanIntervalHours != 12 || list[0].Enabled != true {
		t.Fatalf("List config = %+v", list[0])
	}
	// 另一个 Store 实例能读到同一文件（跨进程/多副本共享）。
	store2, err := New(path)
	if err != nil {
		t.Fatalf("New2: %v", err)
	}
	all, err := store2.All()
	if err != nil || len(all) != 1 {
		t.Fatalf("All = %v, err=%v", all, err)
	}
	if all[0].Password != "secret-password" || all[0].Token != "secret-token" {
		t.Fatalf("All lost credentials: %+v", all[0])
	}
	// 更新时不提交凭据则保留旧凭据。
	_, err = store2.Upsert(Input{Name: "Internal Nexus", RegistryType: "nexus", URL: "http://nexus.internal/v2"})
	if err != nil {
		t.Fatalf("Upsert update: %v", err)
	}
	all, _ = store2.All()
	if all[0].URL != "http://nexus.internal/v2" || all[0].Password != "secret-password" {
		t.Fatalf("update result = %+v", all[0])
	}
	// 文件仍是合法 JSON。
	var parsed map[string]any
	if err := json.Unmarshal(mustRead(t, path), &parsed); err != nil {
		t.Fatalf("file json invalid: %v", err)
	}
	deleted, err := store2.Delete(id)
	if err != nil || !deleted {
		t.Fatalf("Delete = %v, err=%v", deleted, err)
	}
	list, _ = store2.List()
	if len(list) != 0 {
		t.Fatalf("after delete List = %v", list)
	}
}

func TestStore_UpsertValidation(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "c.json"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cases := []Input{
		{RegistryType: "nexus", URL: "http://x"},
		{Name: "a", URL: "http://x"},
		{Name: "a", RegistryType: "nexus"},
	}
	for _, in := range cases {
		if _, err := store.Upsert(in); err == nil {
			t.Fatalf("Upsert(%+v) expected error", in)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}
