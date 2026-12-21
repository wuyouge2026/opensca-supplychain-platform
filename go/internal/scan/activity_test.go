package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeActivitySnapshot(t *testing.T, dir, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "activity-snapshot.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadActivitySnapshot_ValidAndInvalid(t *testing.T) {
	dir := t.TempDir()
	writeActivitySnapshot(t, dir, `{"dataDate":"2026-12-20","repos":{"psf/requests":{"stars":12000,"last_commit_days":20,"open_issues":100,"archived":false,"recent_releases_180d":2}}}`)
	snap, date, path, present := LoadActivitySnapshot(dir)
	if !present || date != "2026-12-20" || len(snap) != 1 || snap["psf/requests"]["stars"] != float64(12000) {
		t.Fatalf("快照加载不符: present=%v date=%q path=%q snap=%v", present, date, path, snap)
	}

	missingDateDir := t.TempDir()
	writeActivitySnapshot(t, missingDateDir, `{"repos":{"psf/requests":{"stars":1}}}`)
	if _, _, _, present := LoadActivitySnapshot(missingDateDir); present {
		t.Errorf("缺少 dataDate 的快照应被忽略")
	}
	brokenDir := t.TempDir()
	writeActivitySnapshot(t, brokenDir, `{not-json`)
	if _, _, _, present := LoadActivitySnapshot(brokenDir); present {
		t.Errorf("损坏快照应被忽略")
	}
	if _, _, _, present := LoadActivitySnapshot(t.TempDir()); present {
		t.Errorf("无快照文件应返回 present=false")
	}
}

func TestActivityRule_ScoreAndFindings(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	data := &RuleData{
		ActivitySnapshot: map[string]map[string]any{
			"request/request": {"stars": 26000, "last_commit_days": 800, "open_issues": 100, "archived": true, "recent_releases_180d": 0},
			"moment/moment":   {"stars": 48000, "last_commit_days": 700, "open_issues": 50, "archived": false, "recent_releases_180d": 0},
			"lodash/lodash":   {"stars": 58000, "last_commit_days": 30, "open_issues": 150, "archived": false, "recent_releases_180d": 3},
		},
		ActivitySnapshotDataDate: "2026-12-20",
	}
	if !data.activityHasDataSource() {
		t.Fatalf("有快照时应视为已配置数据源")
	}

	archived := data.analyzeActivity(Component{Name: "request", Version: "2.88.0"})
	if len(archived) != 1 {
		t.Fatalf("archived 仓库应产出 1 条发现，实际 %d", len(archived))
	}
	f := archived[0]
	if f.RuleID != "ACTIVITY_SCORE_001" || f.Category != "code_quality" || f.Severity != "high" ||
		!strings.Contains(f.Description, "已被存档") || f.ExtraData["repo"] != "request/request" ||
		f.ExtraData["source"] != "libpack-snapshot" || f.ExtraData["dataDate"] != "2026-12-20" ||
		f.ExtraData["activity_score"] != 5.0 {
		t.Errorf("archived finding 不符: %+v", f)
	}

	low := data.analyzeActivity(Component{Name: "moment", Version: "2.29.1"})
	if len(low) != 1 {
		t.Fatalf("低活跃仓库应产出 1 条发现，实际 %d", len(low))
	}
	if low[0].Severity != "medium" || low[0].ExtraData["activity_score"] != 23.0 || !strings.Contains(low[0].Description, "维护活跃度低") {
		t.Errorf("低活跃 finding 不符: %+v", low[0])
	}

	if active := data.analyzeActivity(Component{Name: "lodash", Version: "4.17.21"}); len(active) != 0 {
		t.Errorf("活跃仓库不应产出发现: %+v", active)
	}
	if none := data.analyzeActivity(Component{Name: "unknown-pkg-xyz", Version: "1.0.0"}); len(none) != 0 {
		t.Errorf("无仓库映射/数据源不应产出发现: %+v", none)
	}
	if emptyVer := data.analyzeActivity(Component{Name: "moment", Version: ""}); len(emptyVer) != 0 {
		t.Errorf("空版本不应产出发现: %+v", emptyVer)
	}
}

func TestActivityRule_BuiltinFallbackAndNoDataSource(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	data := &RuleData{}
	if data.activityHasDataSource() {
		t.Fatalf("无快照且无 token 时不应视为已配置数据源")
	}
	findings := data.analyzeActivity(Component{Name: "moment", Version: "2.29.1"})
	if len(findings) != 1 || findings[0].ExtraData["source"] != "builtin_cache" {
		t.Errorf("内置兜底命中应标 builtin_cache: %+v", findings)
	}
}

func TestActivityRule_Priority30AfterSourceRisk(t *testing.T) {
	comp := Component{Name: "moment", Version: "2.29.1"}
	data := &RuleData{
		ActivitySnapshot: map[string]map[string]any{
			"moment/moment": {"stars": 48000, "last_commit_days": 700, "open_issues": 50, "archived": false, "recent_releases_180d": 0},
		},
		ActivitySnapshotDataDate: "2026-12-20",
		CustomRules: []CustomRule{
			{RuleID: "C-30", RuleName: "p30", Category: "custom", Severity: "medium", Priority: 30, MatchType: "component_name", MatchPattern: "moment", MatchMode: "exact"},
		},
	}
	findings := data.AnalyzeComponent(comp, []Component{comp}, RuleFlags{Activity: true})
	if len(findings) != 2 {
		t.Fatalf("期望 2 条发现，实际 %d: %+v", len(findings), findings)
	}
	// ActivityScoreRule 在 Python 默认规则注册顺序中先于自定义规则；同为 priority=30 稳定排序时在前。
	if findings[0].RuleID != "ACTIVITY_SCORE_001" || findings[1].RuleID != "C-30" {
		t.Errorf("同优先级顺序不符: %s, %s", findings[0].RuleID, findings[1].RuleID)
	}
}

func copyTestRulesDir(t *testing.T, withSnapshot bool) string {
	t.Helper()
	src := filepath.Join("testdata", "rules")
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(src, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, entry.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if withSnapshot {
		writeActivitySnapshot(t, dst, `{"dataDate":"2026-12-20","repos":{"psf/requests":{"stars":20000,"last_commit_days":900,"open_issues":500,"archived":true,"recent_releases_180d":0}}}`)
	}
	return dst
}

func TestActivityStage_NoDataSourceSkipsHonestly(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	cfg := Config{
		ProjectPath:         filepath.Join("testdata", "project"),
		OutputDir:           t.TempDir(),
		RulesDir:            copyTestRulesDir(t, false),
		EnableActivityCheck: true,
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	stage := stageBy(t, report, "activityCheck")
	if stage.Ran || stage.Error == "" || !strings.Contains(stage.Error, "未配置活动度数据源") {
		t.Errorf("无数据源应如实跳过: %+v", stage)
	}
}

func TestActivityStage_WithSnapshotRunsAndReports(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	outDir := t.TempDir()
	cfg := fixtureScanConfig(t, outDir, "standard")
	cfg.RulesDir = copyTestRulesDir(t, true)
	cfg.EnableActivityCheck = true
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	stage := stageBy(t, report, "activityCheck")
	if !stage.Ran || stage.Findings < 1 {
		t.Errorf("有快照时 activityCheck 应运行并产出发现: %+v", stage)
	}
	found := false
	for _, f := range report.AllFindings {
		if f.RuleID == "ACTIVITY_SCORE_001" && f.ComponentName == "requests" && strings.Contains(f.Description, "已被存档") {
			found = true
		}
	}
	if !found {
		t.Errorf("report 缺少 requests 活跃度发现: %+v", report.AllFindings)
	}
	readiness, _ := report.DetectorStatus["dataReadiness"].(map[string]any)
	if readiness == nil || readiness["activity_snapshot"] == nil {
		t.Errorf("dataReadiness 缺少 activity_snapshot: %+v", report.DetectorStatus)
	}
}

func TestRefreshActivitySnapshot_GeneratesAndLoads(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/facebook/react":
			_, _ = w.Write([]byte(`{"stargazers_count":12000,"open_issues_count":10,"archived":false,"pushed_at":"2026-12-11T00:00:00Z"}`))
		case r.URL.Path == "/repos/facebook/react/releases":
			_, _ = w.Write([]byte(`[{"published_at":"2026-12-01T00:00:00Z"},{"published_at":"2025-01-01T00:00:00Z"}]`))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer ts.Close()
	t.Setenv("OPENSCA_GITHUB_API_BASE", ts.URL)
	out := filepath.Join(t.TempDir(), "platform", "activity-snapshot.json")
	count, dataDate, err := RefreshActivitySnapshot(context.Background(), out, "", 1, ts.Client(), now)
	if err != nil {
		t.Fatalf("RefreshActivitySnapshot: %v", err)
	}
	if count != 1 || dataDate != "2026-12-21" {
		t.Errorf("快照元数据不符: count=%d dataDate=%q", count, dataDate)
	}
	snap, loadedDate, _, present := LoadActivitySnapshot(filepath.Dir(out))
	if !present || loadedDate != "2026-12-21" || snap["facebook/react"]["last_commit_days"] != float64(10) || snap["facebook/react"]["recent_releases_180d"] != float64(1) {
		t.Errorf("生成快照内容不符: present=%v date=%q snap=%v", present, loadedDate, snap)
	}
}

func TestRefreshActivitySnapshot_AllFailedNoEmptyFile(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer ts.Close()
	t.Setenv("OPENSCA_GITHUB_API_BASE", ts.URL)
	out := filepath.Join(t.TempDir(), "activity-snapshot.json")
	if _, _, err := RefreshActivitySnapshot(context.Background(), out, "", 1, ts.Client(), time.Now()); err == nil || !strings.Contains(err.Error(), "全部失败") {
		t.Errorf("全部失败应返回错误: %v", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("全部失败不应写出空快照文件")
	}
}
