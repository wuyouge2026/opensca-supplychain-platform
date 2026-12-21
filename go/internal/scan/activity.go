package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 本文件是 Python core/rules/activity_score.py 的 Go 移植（Phase 3d：ACTIVITY_SCORE_001）：
//   - 仓库解析：raw_metadata 仓库 URL → purl github → 常见包名映射 → vendor/name 推断；
//   - 数据源优先级：GitHub API（配置 GITHUB_TOKEN 时）→ libpack 离线快照
//     （rules_dir/activity-snapshot.json，必须带 dataDate）→ 内置样例表；
//   - 评分/严重度/描述/推荐语/extra_data 与 Python 保持一致；活跃（score>=50）不产出 Finding；
//   - 无数据源时不编造结论。
//
// 快照供给：`opensca-go refresh-activity` 调 GitHub REST API 生成 activity-snapshot.json
//（见 activity_snapshot.go），由定时任务/运维定期刷新。

const activityRuleID = "ACTIVITY_SCORE_001"

type activityRepoInfo map[string]any

// builtinActivityRepoCache 对齐 Python BUILTIN_REPO_CACHE（仅作最后兜底，不算"已配置数据源"）。
var builtinActivityRepoCache = map[string]activityRepoInfo{
	"lodash/lodash":                    {"stars": 58000, "last_commit_days": 30, "open_issues": 150, "archived": false, "recent_releases_180d": 3},
	"axios/axios":                      {"stars": 105000, "last_commit_days": 14, "open_issues": 200, "archived": false, "recent_releases_180d": 5},
	"expressjs/express":                {"stars": 65000, "last_commit_days": 21, "open_issues": 80, "archived": false, "recent_releases_180d": 2},
	"spring-projects/spring-framework": {"stars": 56000, "last_commit_days": 7, "open_issues": 300, "archived": false, "recent_releases_180d": 8},
	"python/cpython":                   {"stars": 63000, "last_commit_days": 1, "open_issues": 5000, "archived": false, "recent_releases_180d": 6},
	"golang/go":                        {"stars": 124000, "last_commit_days": 1, "open_issues": 8000, "archived": false, "recent_releases_180d": 4},
	"rust-lang/rust":                   {"stars": 98000, "last_commit_days": 1, "open_issues": 6000, "archived": false, "recent_releases_180d": 12},
	"django/django":                    {"stars": 80000, "last_commit_days": 3, "open_issues": 400, "archived": false, "recent_releases_180d": 4},
	"request/request":                  {"stars": 26000, "last_commit_days": 800, "open_issues": 100, "archived": true, "recent_releases_180d": 0},
	"moment/moment":                    {"stars": 48000, "last_commit_days": 700, "open_issues": 50, "archived": false, "recent_releases_180d": 0},
}

var activityCommonNameMap = map[string]string{
	"lodash": "lodash/lodash", "express": "expressjs/express", "axios": "axios/axios",
	"react": "facebook/react", "moment": "moment/moment", "request": "request/request",
	"django": "django/django", "flask": "pallets/flask", "requests": "psf/requests",
	"numpy": "numpy/numpy", "urllib3": "urllib3/urllib3", "boto3": "boto/boto3",
	"spring-core": "spring-projects/spring-framework", "spring-boot": "spring-projects/spring-boot",
	"jackson-databind": "FasterXML/jackson-databind", "log4j-core": "apache/logging-log4j2",
	"log4j-api": "apache/logging-log4j2", "gunicorn": "benoitc/gunicorn",
	"jinja2": "pallets/jinja", "cryptography": "pyca/cryptography", "pillow": "python-pillow/Pillow",
	"golang.org/x/net": "golang/net", "serde": "serde-rs/serde", "tokio": "tokio-rs/tokio",
	"openssl": "openssl/openssl",
}

var activityGithubPatterns = []string{
	"github.com/", "https://github.com/", "git@github.com:", "http://github.com/",
}

func extractGitHubRepo(url string) string {
	if url == "" {
		return ""
	}
	for _, pattern := range activityGithubPatterns {
		if idx := strings.Index(url, pattern); idx >= 0 {
			after := url[idx+len(pattern):]
			parts := strings.Split(after, "/")
			if len(parts) >= 2 {
				owner := parts[0]
				repo := parts[1]
				if cut := strings.Index(repo, "."); cut >= 0 {
					repo = repo[:cut]
				}
				if cut := strings.IndexAny(repo, "#?"); cut >= 0 {
					repo = repo[:cut]
				}
				if owner != "" && repo != "" {
					return owner + "/" + repo
				}
			}
		}
	}
	return ""
}

func extractGitHubFromMetadata(comp Component) string {
	if len(comp.RawMetadata) == 0 {
		return ""
	}
	for _, key := range []string{"source_repository_url", "vcs_url", "repository_url", "homepage"} {
		if val, ok := comp.RawMetadata[key].(string); ok && val != "" {
			if repo := extractGitHubRepo(val); repo != "" {
				return repo
			}
		}
	}
	return ""
}

func extractGitHubFromPurl(purl, name string) string {
	if purl != "" && strings.Contains(purl, "github") && strings.Contains(purl, "/") {
		parts := strings.Split(purl, "/")
		for i, part := range parts {
			if part == "github" && i+2 < len(parts) {
				return parts[i+1] + "/" + parts[i+2]
			}
		}
	}
	return activityCommonNameMap[name]
}

func resolveActivityRepo(comp Component) string {
	if repo := extractGitHubFromMetadata(comp); repo != "" {
		return repo
	}
	if repo := extractGitHubFromPurl(comp.Purl, comp.Name); repo != "" {
		return repo
	}
	if comp.Vendor != "" && comp.Name != "" {
		vendorClean := strings.ReplaceAll(strings.ReplaceAll(comp.Vendor, "org.", ""), "com.", "")
		return vendorClean + "/" + comp.Name
	}
	return ""
}

func activityCalculateScore(info activityRepoInfo) float64 {
	if getBool(info, "archived", false) {
		return 5.0
	}
	score := 50.0
	lastCommit := getFloat(info, "last_commit_days", 365)
	switch {
	case lastCommit <= 7:
		score += 30
	case lastCommit <= 30:
		score += 20
	case lastCommit <= 90:
		score += 10
	case lastCommit <= 180:
		score -= 10
	case lastCommit <= 365:
		score -= 20
	default:
		score -= 30
	}
	releases := getInt(info, "recent_releases_180d", 0)
	if add := releases * 3; add > 15 {
		score += 15
	} else {
		score += float64(add)
	}
	stars := getFloat(info, "stars", 0)
	if stars > 50000 {
		score += 5
	} else if stars > 10000 {
		score += 3
	}
	if getFloat(info, "open_issues", 0) > 1000 {
		score -= 5
	}
	return math.Max(0, math.Min(100, score))
}

func activityScoreSeverity(score float64) string {
	if score < 10 {
		return "high"
	}
	if score < 30 {
		return "medium"
	}
	if score < 50 {
		return "low"
	}
	return "info"
}

func copyActivityInfo(src activityRepoInfo) activityRepoInfo {
	out := activityRepoInfo{}
	for k, v := range src {
		out[k] = v
	}
	return out
}

func getBool(m map[string]any, key string, fallback bool) bool {
	if m == nil {
		return fallback
	}
	if v, ok := m[key].(bool); ok {
		return v
	}
	return fallback
}

// activityHasDataSource 对齐 Python has_data_source：快照非空或配置了 GITHUB_TOKEN。
func (d *RuleData) activityHasDataSource() bool {
	return len(d.ActivitySnapshot) > 0 || strings.TrimSpace(os.Getenv("GITHUB_TOKEN")) != ""
}

// fetchActivityRepoInfo 按 GitHub API → 离线快照 → 内置样例表取数；均未命中返回 nil。
func (d *RuleData) fetchActivityRepoInfo(repo string) activityRepoInfo {
	if d.ActivityCache == nil {
		d.ActivityCache = map[string]activityRepoInfo{}
	}
	if cached, ok := d.ActivityCache[repo]; ok {
		return copyActivityInfo(cached)
	}
	token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if token != "" {
		if info, err := fetchActivityFromGitHub(repo, token); err == nil && info != nil {
			info["source"] = "github_api"
			d.ActivityCache[repo] = copyActivityInfo(info)
			return info
		}
	}
	if d.ActivitySnapshot != nil {
		if snap, ok := d.ActivitySnapshot[repo]; ok {
			info := copyActivityInfo(snap)
			info["source"] = "libpack-snapshot"
			if d.ActivitySnapshotDataDate != "" {
				info["dataDate"] = d.ActivitySnapshotDataDate
			}
			d.ActivityCache[repo] = copyActivityInfo(info)
			return info
		}
	}
	if builtin, ok := builtinActivityRepoCache[repo]; ok {
		info := copyActivityInfo(builtin)
		info["source"] = "builtin_cache"
		d.ActivityCache[repo] = copyActivityInfo(info)
		return info
	}
	return nil
}

// analyzeActivity 对单组件执行维护活跃度评分（对齐 ActivityScoreRule.analyze）。
func (d *RuleData) analyzeActivity(comp Component) []Finding {
	if comp.Name == "" || comp.Version == "" {
		return nil
	}
	repo := resolveActivityRepo(comp)
	if repo == "" {
		return nil
	}
	info := d.fetchActivityRepoInfo(repo)
	if info == nil {
		return nil
	}
	score := activityCalculateScore(info)
	if score >= 50 {
		return nil
	}
	severity := activityScoreSeverity(score)
	archived := getBool(info, "archived", false)
	var desc, rec string
	if archived {
		desc = fmt.Sprintf("组件 %s@%s 的仓库 %s 已被存档，不再接收任何更新", comp.Name, comp.Version, repo)
		rec = "立即寻找替代组件，已存档的仓库不会再收到安全更新"
	} else if score < 30 {
		desc = fmt.Sprintf("组件 %s@%s 的仓库 %s 维护活跃度低（评分 %.0f/100），最后提交约 %v 天前",
			comp.Name, comp.Version, repo, score, info["last_commit_days"])
		rec = "评估是否需替换为活跃维护的替代组件"
	} else {
		desc = fmt.Sprintf("组件 %s@%s 的仓库 %s 维护活跃度一般（评分 %.0f/100）", comp.Name, comp.Version, repo, score)
		rec = "关注组件维护状态，提前规划替代方案"
	}
	f := NewFinding()
	f.RuleID = activityRuleID
	f.RuleName = "组件维护活跃度评分"
	f.Category = "code_quality"
	f.Severity = severity
	f.Description = desc
	f.Recommendation = rec
	f.ExtraData = map[string]any{
		"repo":                 repo,
		"activity_score":       score,
		"archived":             archived,
		"last_commit_days":     getInt(info, "last_commit_days", 0),
		"recent_releases_180d": getInt(info, "recent_releases_180d", 0),
		"stars":                getInt(info, "stars", 0),
		"source":               getStr(info, "source", "unknown"),
		"dataDate":             getStr(info, "dataDate", ""),
	}
	f.ComponentName = comp.Name
	f.ComponentVersion = comp.Version
	return []Finding{f}
}

// ---- 离线快照加载 ----

type activitySnapshotFile struct {
	DataDate string                    `json:"dataDate"`
	Repos    map[string]map[string]any `json:"repos"`
}

var activitySnapshotDatePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// LoadActivitySnapshot 读取 <rulesDir>/activity-snapshot.json；缺失/损坏/无 dataDate 时返回空。
func LoadActivitySnapshot(rulesDir string) (map[string]map[string]any, string, string, bool) {
	path := ""
	if strings.TrimSpace(rulesDir) != "" {
		path = filepath.Join(rulesDir, "activity-snapshot.json")
	}
	if path == "" {
		return nil, "", "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", path, false
	}
	var payload activitySnapshotFile
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, "", path, false
	}
	if len(payload.Repos) == 0 || strings.TrimSpace(payload.DataDate) == "" {
		return nil, "", path, false
	}
	out := make(map[string]map[string]any, len(payload.Repos))
	for repo, info := range payload.Repos {
		if info != nil {
			out[repo] = info
		}
	}
	if len(out) == 0 {
		return nil, "", path, false
	}
	return out, strings.TrimSpace(payload.DataDate), path, true
}

func activityToday() string {
	return time.Now().Format("2006-01-02")
}

// 防止 regexp/unused 相关误报（activitySnapshotDatePattern 供快照生成/校验使用）。
func validActivitySnapshotDate(value string) bool {
	return activitySnapshotDatePattern.MatchString(strings.TrimSpace(value))
}
