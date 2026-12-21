package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeSPDXForCompat(t *testing.T) {
	cases := map[string]string{
		"GPL-3.0-only":     "gpl-3.0-only",
		"GPL-2.0+":         "gpl-2.0+",
		"GPL-2.0-or-later": "gpl-3.0-only", // 对齐 Python 字典遍历回落结果
		"Apache-2.0":       "apache-2.0",
		"MIT":              "mit",
		"GPL-2.0-only":     "gpl-2.0-only",
		"SSPL-1.0":         "sspl-1.0",
		"BSD-3-Clause":     "bsd-3-clause",
		"Custom-X":         "custom-x",
	}
	for in, want := range cases {
		if got := NormalizeSPDXForCompat(in); got != want {
			t.Errorf("NormalizeSPDXForCompat(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckLicenseCompatibility(t *testing.T) {
	cases := []struct {
		a, b string
		want string
	}{
		{"gpl-3.0-only", "gpl-3.0-only", "compatible"},
		{"gpl-3.0-only", "apache-2.0", "incompatible"},
		{"gpl-3.0-only", "gpl-2.0-only", "conditional"},
		{"gpl-3.0-only", "lgpl-2.1-only", "one_way"},
		{"lgpl-2.1-only", "gpl-3.0-only", "one_way"}, // 矩阵正向即为 one_way
		{"gpl-2.0+", "gpl-3.0-only", "incompatible"},
		{"mit", "apache-2.0", "compatible"},
		{"custom-x", "mit", "incompatible"}, // 都不在矩阵中 → 保守 incompat
	}
	for _, tc := range cases {
		if got := CheckLicenseCompatibility(tc.a, tc.b); got != tc.want {
			t.Errorf("CheckLicenseCompatibility(%q,%q) = %q, want %q", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAnalyzeLicenseCompatibility_ParityWithPython(t *testing.T) {
	comps := []Component{
		{Name: "a", Version: "1", LicenseSpdxID: "GPL-3.0-only"},
		{Name: "b", Version: "1", LicenseSpdxID: "Apache-2.0"},
		{Name: "c", Version: "1", LicenseSpdxID: "MIT"},
		{Name: "d", Version: "1", LicenseSpdxID: "GPL-2.0-only"},
		{Name: "e", Version: "1", LicenseSpdxID: "MIT"}, // 同名不同组件但同许可证：无冲突
	}
	type item struct{ sev, other, compat string }
	got := map[string][]item{}
	for _, comp := range comps {
		for _, f := range AnalyzeLicenseCompatibility(comp, comps) {
			if f.RuleID != "LICENSE_COMPAT_001" || f.Category != "license" ||
				f.ExtraData["check_type"] != "license_compatibility" ||
				f.ExtraData["conflict_with"] != getStr(f.ExtraData, "conflict_with", "") {
				t.Errorf("finding 元数据不符: %+v", f)
			}
			got[comp.Name] = append(got[comp.Name], item{f.Severity, getStr(f.ExtraData, "conflict_with", ""), getStr(f.ExtraData, "compat_type", "")})
		}
	}
	// 对齐 Python：a 与 c(MIT) 配对后，e(同为 MIT) 被视为已检查的同一对跳过；
	// e 侧 mit→gpl-3.0-only 为 compatible，因此 e 无 finding。
	want := map[string][]item{
		"a": {{"high", "b", "incompatible"}, {"high", "c", "incompatible"}, {"medium", "d", "conditional"}},
		"b": {{"high", "a", "incompatible"}, {"high", "d", "incompatible"}},
		"c": {},
		"d": {{"high", "a", "incompatible"}, {"high", "b", "incompatible"}},
		"e": {},
	}
	for name, wantItems := range want {
		gotItems := got[name]
		if len(gotItems) != len(wantItems) {
			t.Errorf("组件 %s findings = %v, want %v", name, gotItems, wantItems)
			continue
		}
		for i := range wantItems {
			if gotItems[i] != wantItems[i] {
				t.Errorf("组件 %s[%d] = %v, want %v", name, i, gotItems[i], wantItems[i])
			}
		}
	}
	// 描述文案抽查
	findings := AnalyzeLicenseCompatibility(comps[0], comps)
	if !strings.Contains(findings[0].Description, "许可证不兼容：组件 a (GPL-3.0-only) 与组件 b (Apache-2.0) 的许可证不兼容") {
		t.Errorf("描述不符: %q", findings[0].Description)
	}
	if !strings.Contains(findings[0].Recommendation, "建议替换 a 或 b 的许可证兼容版本") {
		t.Errorf("建议不符: %q", findings[0].Recommendation)
	}
	// 无许可证 / 空组件表 → 无 finding
	if got := AnalyzeLicenseCompatibility(Component{Name: "x", Version: "1"}, comps); len(got) != 0 {
		t.Errorf("无许可证组件不应产生 finding: %+v", got)
	}
	if got := AnalyzeLicenseCompatibility(comps[0], nil); len(got) != 0 {
		t.Errorf("空组件表不应产生 finding: %+v", got)
	}
}

func TestAnalyzeContainerConfig(t *testing.T) {
	dir := t.TempDir()
	dockerfile := filepath.Join(dir, "Dockerfile")
	writeFile(t, dockerfile, strings.Join([]string{
		"FROM node:latest",
		"RUN apt-get install -y curl",
		"ADD app /app",
		"EXPOSE 0.0.0.0",
	}, "\n"))
	comp := Component{Name: "web", Version: "1.0", Paths: []string{dockerfile}}
	findings := AnalyzeContainerConfig(comp)
	byID := map[string]Finding{}
	for _, f := range findings {
		byID[f.RuleID] = f
		if f.Category != "code_quality" || f.ComponentName != "web" || f.ExtraData["category"] != "container_security" {
			t.Errorf("finding 元数据不符: %+v", f)
		}
	}
	wantIDs := []string{
		"CONTAINER-ROOT-USER", "CONTAINER-NO-HEALTHCHECK", "CONTAINER-EXPOSE-ALL", "CONTAINER-ADD-VS-COPY",
		"CONTAINER-NO-LABEL", "CONTAINER-WGET-CURL", "CONTAINER-LATEST-TAG", "CONTAINER-BIND-ALL",
	}
	if len(findings) != len(wantIDs) {
		t.Fatalf("findings = %d, want %d: %v", len(findings), len(wantIDs), byID)
	}
	for _, id := range wantIDs {
		if _, ok := byID[id]; !ok {
			t.Errorf("缺少 %s", id)
		}
	}
	// NO-CACHE 命中安装命令（expect_match=True 且已匹配）→ 不报
	if _, ok := byID["CONTAINER-NO-CACHE"]; ok {
		t.Error("有安装命令时不应报 CONTAINER-NO-CACHE")
	}
	rootUser := byID["CONTAINER-ROOT-USER"]
	if rootUser.Severity != "high" || rootUser.ExtraData["base_score"] != 75.0 || rootUser.ExtraData["cis_id"] != "4.1" {
		t.Errorf("ROOT-USER 字段不符: %+v", rootUser)
	}
	if _, hasMatched := rootUser.ExtraData["matched_text"]; hasMatched {
		t.Errorf("expect_match 未命中分支不应有 matched_text: %v", rootUser.ExtraData)
	}
	expose := byID["CONTAINER-EXPOSE-ALL"]
	if expose.ExtraData["matched_text"] != "EXPOSE 0.0.0.0" || expose.ExtraData["cis_id"] != "4.4" {
		t.Errorf("EXPOSE-ALL 字段不符: %v", expose.ExtraData)
	}
	if !strings.Contains(expose.Description, "EXPOSE 未指定") {
		t.Errorf("描述不符: %q", expose.Description)
	}

	// 合规 Dockerfile → 无 finding
	goodDir := t.TempDir()
	goodPath := filepath.Join(goodDir, "docker", "Dockerfile")
	writeFile(t, goodPath, strings.Join([]string{
		"FROM node:18-alpine",
		"LABEL maintainer=team",
		"RUN apk add --no-cache tini",
		"USER appuser",
		"HEALTHCHECK CMD wget -q --spider http://localhost/ || exit 1",
		"CMD [\"tini\", \"node\", \"server.js\"]",
	}, "\n"))
	goodComp := Component{Name: "web", Version: "1.0", Paths: []string{goodPath}}
	if got := AnalyzeContainerConfig(goodComp); len(got) != 0 {
		t.Errorf("合规 Dockerfile 不应产生 finding: %+v", got)
	}
	// 无 Dockerfile 路径 → 无 finding
	if got := AnalyzeContainerConfig(Component{Name: "x", Version: "1", Paths: []string{"/src/main.py"}}); len(got) != 0 {
		t.Errorf("非容器组件不应产生 finding: %+v", got)
	}
}

func TestHasAnyDockerfileComponents(t *testing.T) {
	comps := []EnhancedComponent{
		{Component: Component{Name: "a", Paths: []string{"/src/main.go"}}},
		{Component: Component{Name: "b", Paths: []string{"/repo/docker/deploy.yml"}}},
	}
	if !HasAnyDockerfileComponents(comps) {
		t.Error("存在 /docker/ 路径时应返回 true")
	}
	if HasAnyDockerfileComponents(comps[:1]) {
		t.Error("无容器配置路径时应返回 false")
	}
}

func TestCNVulnSQLite_ReadAndResolve(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "vulndb.sqlite")
	if err := EnsureVulnDBTable(dbPath); err != nil {
		t.Fatal(err)
	}
	entries := []cnVulnEntry{
		{ID: "SQL-1", CveID: "CVE-2022-0001", Vendor: "org.apache.logging.log4j", Product: "log4j-core", VersionRange: "[2.0.0,2.15.0)", Name: "n1", Suggestion: "upgrade", SecurityLevelID: 1},
		{ID: "SQL-2", Product: "log4j-core", VersionRange: "[2.0.0,2.17.0)", Name: "n2", SecurityLevelID: 2},
		{ID: "SQL-3", Product: "lodash", VersionRange: "*", Name: "n3", SecurityLevelID: 3},
	}
	for _, e := range entries {
		if err := InsertCNVulnEntry(dbPath, e); err != nil {
			t.Fatal(err)
		}
	}
	if !UsableCNVulnSQLite(dbPath) {
		t.Fatal("刚创建的库应可用")
	}
	if UsableCNVulnSQLite(filepath.Join(t.TempDir(), "missing.sqlite")) || UsableCNVulnSQLite("") {
		t.Error("不存在/空路径不应可用")
	}
	notDB := filepath.Join(t.TempDir(), "not.sqlite")
	os.WriteFile(notDB, []byte("plain text"), 0o644)
	if UsableCNVulnSQLite(notDB) {
		t.Error("非 SQLite 文件不应可用")
	}
	if got := CountCNVulnSQLite(dbPath); got != 3 {
		t.Errorf("CountCNVulnSQLite = %d, want 3", got)
	}

	// 解析优先级：显式绝对路径 > 环境变量 > rules_dir/vulndb.sqlite
	t.Setenv("OPENSCA_CN_VULN_DB", "")
	if got := ResolveCNVulnSQLite(dbPath, ""); got != dbPath {
		t.Errorf("显式路径应生效: %q", got)
	}
	if got := ResolveCNVulnSQLite("relative.sqlite", t.TempDir()); got != "" {
		t.Errorf("相对路径应被忽略: %q", got)
	}
	t.Setenv("OPENSCA_CN_VULN_DB", dbPath)
	if got := ResolveCNVulnSQLite("", ""); got != dbPath {
		t.Errorf("环境变量应生效: %q", got)
	}
	t.Setenv("OPENSCA_CN_VULN_DB", "")
	rulesDir := t.TempDir()
	// 复制 db 到 rulesDir/vulndb.sqlite（直接写文件内容即可）
	data, _ := os.ReadFile(dbPath)
	if err := os.WriteFile(filepath.Join(rulesDir, "vulndb.sqlite"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveCNVulnSQLite("", rulesDir); got != filepath.Join(rulesDir, "vulndb.sqlite") {
		t.Errorf("rules_dir 默认库应生效: %q", got)
	}
	if got := ResolveCNVulnSQLite("", t.TempDir()); got != "" {
		t.Errorf("无可用库应返回空串: %q", got)
	}

	// 查询：vendor 空 → 全部同 product；vendor 非空 → 匹配或 vendor='' 的记录
	if rows, err := QueryCNVulnSQLite(dbPath, "", "log4j-core"); err != nil || len(rows) != 2 {
		t.Errorf("vendor 空查询 = %d, %v", len(rows), err)
	}
	if rows, err := QueryCNVulnSQLite(dbPath, "org.apache.logging.log4j", "log4j-core"); err != nil || len(rows) != 2 {
		t.Errorf("vendor 匹配查询 = %d, %v（SQL-1 的 vendor 命中 + SQL-2 vendor=''）", len(rows), err)
	}
	if rows, err := QueryCNVulnSQLite(dbPath, "unrelated.vendor", "log4j-core"); err != nil || len(rows) != 1 || rows[0].ID != "SQL-2" {
		t.Errorf("vendor 不匹配应只返回 vendor='' 记录: %+v, %v", rows, err)
	}

	// RuleData：SQLite 优先于 JSON；SQLite 查询成功但 0 条时不回落 JSON
	ruleData := &RuleData{
		CNVuln:       []cnVulnEntry{{ID: "JSON-1", Product: "log4j-core", VersionRange: "*", Name: "json entry", SecurityLevelID: 4}, {ID: "JSON-ONLY", Product: "tensrflwo", VersionRange: "*", Name: "json only", SecurityLevelID: 1}},
		CNVulnSQLite: dbPath,
	}
	got := ruleData.analyzeCNVuln(Component{Name: "log4j-core", Version: "2.14.1"})
	if len(got) != 2 {
		t.Fatalf("SQLite 优先查询 = %d, want 2: %+v", len(got), got)
	}
	byRuleCVE := map[string]Finding{}
	for _, f := range got {
		byRuleCVE[getStr(f.ExtraData, "cve_id", "")] = f
	}
	if f, ok := byRuleCVE["CVE-2022-0001"]; !ok || f.Severity != "critical" || getStr(f.ExtraData, "vuln_id", "") != "SQL-1" {
		t.Errorf("SQL-1 映射不符: %+v", got)
	}
	if len(ruleData.analyzeCNVuln(Component{Name: "log4j-core", Version: "2.17.0"})) != 0 {
		t.Error("2.17.0 不应命中 SQLite 两条区间")
	}
	if rows := ruleData.analyzeCNVuln(Component{Name: "tensrflwo", Version: "1.0"}); len(rows) != 0 {
		t.Errorf("SQLite 可用时 0 条不应回落 JSON: %+v", rows)
	}
	// 未配置 SQLite 时回落 JSON
	jsonOnly := &RuleData{CNVuln: ruleData.CNVuln}
	if rows := jsonOnly.analyzeCNVuln(Component{Name: "tensrflwo", Version: "1.0"}); len(rows) != 1 {
		t.Errorf("SQLite 未配置时应使用 JSON: %+v", rows)
	}
}

func TestScanner_CNVulnSQLite_CoverageAndReadiness(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "vulndb.sqlite")
	if err := EnsureVulnDBTable(dbPath); err != nil {
		t.Fatal(err)
	}
	if err := InsertCNVulnEntry(dbPath, cnVulnEntry{ID: "SQL-1", Product: "log4j-core", VersionRange: "[2.0.0,2.15.0)", Name: "n1", SecurityLevelID: 1}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENSCA_CN_VULN_DB", "")
	cfg := Config{
		ProjectPath: filepath.Join("testdata", "project"),
		OutputDir:   t.TempDir(),
		RulesDir:    filepath.Join("testdata", "rules"),
		CNVulnDB:    dbPath,
	}
	report, err := (&Scanner{Config: cfg}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var cnStage *StageSummary
	for i := range report.EngineCoverage {
		if report.EngineCoverage[i].Stage == "cnVuln" {
			cnStage = &report.EngineCoverage[i]
		}
	}
	if cnStage == nil || !cnStage.Ran {
		t.Fatalf("cnVuln 阶段应运行: %+v", cnStage)
	}
	if !strings.Contains(cnStage.Note, "（SQLite："+dbPath+"）") || !strings.Contains(cnStage.Note, "JSON ") {
		t.Errorf("cnVuln note 应同时包含 SQLite 与 JSON 信息: %q", cnStage.Note)
	}
	readiness, _ := report.DetectorStatus["dataReadiness"].(map[string]any)
	sqliteEntry, ok := readiness["cn_vuln_sqlite"].(map[string]any)
	if !ok {
		t.Fatalf("dataReadiness 缺少 cn_vuln_sqlite: %v", readiness)
	}
	if sqliteEntry["records"] != 1 || sqliteEntry["present"] != true {
		t.Errorf("cn_vuln_sqlite readiness 不符: %v", sqliteEntry)
	}
}
