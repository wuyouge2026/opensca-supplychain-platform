package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 本文件实现 activity-snapshot.json 的供给（Phase 3d：替代旧 Celery libpack_refresh 的 activity 段）：
//   - `opensca-go refresh-activity` 调 GitHub REST API 抓取种子仓库的维护活跃度指标；
//   - 写出 {dataDate, repos:{owner/repo:{stars,last_commit_days,open_issues,archived,recent_releases_180d}}}；
//   - 单仓库失败静默跳过，连续失败 5 次提前停止（匿名限流保护）；全部失败明确报错。
// 环境变量 `OPENSCA_GITHUB_API_BASE` 可覆盖 API 根地址（测试/内网代理用）。

var activitySeedRepos = []string{
	// 前端/Node 生态
	"facebook/react", "vuejs/core", "angular/angular", "sveltejs/svelte",
	"nodejs/node", "denoland/deno", "oven-sh/bun", "evanw/esbuild", "vitejs/vite",
	"webpack/webpack", "rollup/rollup", "babel/babel", "microsoft/TypeScript",
	"eslint/eslint", "prettier/prettier", "jestjs/jest", "vitest-dev/vitest",
	"microsoft/playwright", "puppeteer/puppeteer",
	"axios/axios", "lodash/lodash", "moment/moment", "date-fns/date-fns",
	"expressjs/express", "fastify/fastify", "koajs/koa", "nestjs/nest",
	"socketio/socket.io", "prisma/prisma", "sequelize/sequelize", "typeorm/typeorm",
	"redis/ioredis", "brianc/node-postgres", "jsdom/jsdom",
	"tailwindlabs/tailwindcss", "mui/material-ui", "ant-design/ant-design",
	"remix-run/react-router", "reduxjs/redux", "pmndrs/zustand",
	"apache/echarts", "d3/d3", "chartjs/Chart.js",
	// Python 生态
	"python/cpython", "pypa/pip", "python-poetry/poetry", "pypa/setuptools",
	"psf/requests", "aio-libs/aiohttp", "encode/httpx", "encode/starlette",
	"fastapi/fastapi", "pallets/flask", "django/django", "pydantic/pydantic",
	"sqlalchemy/sqlalchemy", "celery/celery", "redis/redis-py",
	"pandas-dev/pandas", "numpy/numpy", "scipy/scipy", "scikit-learn/scikit-learn",
	"pallets/click", "pytest-dev/pytest",
	"yaml/pyyaml", "psycopg/psycopg2",
	// Java/JVM 生态
	"spring-projects/spring-framework", "spring-projects/spring-boot",
	"spring-projects/spring-security", "spring-cloud/spring-cloud-config",
	"mybatis/mybatis-3", "mybatis/spring-boot-starter",
	"apache/dubbo", "apache/shardingsphere", "apache/zookeeper",
	"netty/netty", "grpc/grpc-java", "elastic/elasticsearch",
	"redis/lettuce", "ben-manes/caffeine",
	"junit-team/junit5", "mockito/mockito", "assertj/assertj",
	"FasterXML/jackson-databind", "square/okhttp",
	"google/gson", "projectlombok/lombok", "logfellow/log4j2",
	"apache/logging-log4j2", "quartz-scheduler/quartz",
	"hibernate/hibernate-orm", "jetty/jetty.project", "apache/tomcat",
	// Go 生态
	"golang/go", "golang/net", "grpc/grpc-go", "gin-gonic/gin",
	"gorilla/mux", "redis/go-redis", "go-sql-driver/mysql",
	"lib/pq", "jackc/pgx", "spf13/cobra", "spf13/viper",
	"sirupsen/logrus", "uber-go/zap", "go-gorm/gorm",
	// Rust 生态
	"rust-lang/rust", "serde-rs/serde", "tokio-rs/tokio", "clap-rs/clap",
	"hyperium/hyper", "seanmonstar/reqwest", "actix/actix-web",
	// 基础设施/云原生
	"kubernetes/kubernetes", "docker/compose", "moby/moby", "containerd/containerd",
	"helm/helm", "istio/istio", "prometheus/prometheus", "grafana/grafana",
	"nginx/nginx", "apache/httpd", "haproxy/haproxy", "envoyproxy/envoy",
	"hashicorp/terraform", "hashicorp/vault", "ansible/ansible",
	"aquasecurity/trivy", "aboutcode-org/scancode-toolkit", "returntocorp/semgrep",
}

func githubAPIBase() string {
	if v := strings.TrimSpace(os.Getenv("OPENSCA_GITHUB_API_BASE")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "https://api.github.com"
}

type githubRepoMeta struct {
	StargazersCount int    `json:"stargazers_count"`
	OpenIssuesCount int    `json:"open_issues_count"`
	Archived        bool   `json:"archived"`
	PushedAt        string `json:"pushed_at"`
}

type githubReleaseMeta struct {
	PublishedAt string `json:"published_at"`
}

func githubGetJSON(ctx context.Context, client *http.Client, path, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubAPIBase()+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "opensca-go")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// fetchActivityFromGitHub 对应 Python ActivityScoreRule._call_github_api。
func fetchActivityFromGitHub(repo, token string) (activityRepoInfo, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var meta githubRepoMeta
	if err := githubGetJSON(ctx, client, "/repos/"+repo, token, &meta); err != nil {
		return nil, err
	}
	lastCommitDays := 365
	if meta.PushedAt != "" {
		if pushed, err := time.Parse(time.RFC3339, meta.PushedAt); err == nil {
			days := int(time.Since(pushed).Hours() / 24)
			if days < 0 {
				days = 0
			}
			lastCommitDays = days
		}
	}
	recentReleases := 0
	var releases []githubReleaseMeta
	if err := githubGetJSON(ctx, client, "/repos/"+repo+"/releases?per_page=5", token, &releases); err == nil {
		cutoff := time.Now().Add(-180 * 24 * time.Hour)
		for _, rel := range releases {
			if pub, err := time.Parse(time.RFC3339, rel.PublishedAt); err == nil && !pub.Before(cutoff) {
				recentReleases++
			}
		}
	}
	return activityRepoInfo{
		"stars":                meta.StargazersCount,
		"last_commit_days":     lastCommitDays,
		"open_issues":          meta.OpenIssuesCount,
		"archived":             meta.Archived,
		"recent_releases_180d": recentReleases,
	}, nil
}

// RefreshActivitySnapshot 抓取种子仓库活跃度并原子写入 outPath。
// 返回实际写入的仓库数与 dataDate；所有仓库均失败时返回错误（不写空快照）。
func RefreshActivitySnapshot(ctx context.Context, outPath, token string, maxRepos int, client *http.Client, now time.Time) (int, string, error) {
	if strings.TrimSpace(outPath) == "" {
		return 0, "", fmt.Errorf("快照输出路径不能为空")
	}
	if maxRepos <= 0 || maxRepos > len(activitySeedRepos) {
		maxRepos = len(activitySeedRepos)
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	repos := map[string]map[string]any{}
	consecutiveFailures := 0
	for _, repo := range activitySeedRepos[:maxRepos] {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		var meta githubRepoMeta
		if err := githubGetJSON(ctx, client, "/repos/"+repo, token, &meta); err != nil {
			consecutiveFailures++
			if consecutiveFailures >= 5 {
				break
			}
			continue
		}
		lastCommitDays := 365
		if meta.PushedAt != "" {
			if pushed, err := time.Parse(time.RFC3339, meta.PushedAt); err == nil {
				days := int(now.Sub(pushed).Hours() / 24)
				if days < 0 {
					days = 0
				}
				lastCommitDays = days
			}
		}
		recentReleases := 0
		var releases []githubReleaseMeta
		if err := githubGetJSON(ctx, client, "/repos/"+repo+"/releases?per_page=5", token, &releases); err == nil {
			cutoff := now.Add(-180 * 24 * time.Hour)
			for _, rel := range releases {
				if pub, err := time.Parse(time.RFC3339, rel.PublishedAt); err == nil && !pub.Before(cutoff) {
					recentReleases++
				}
			}
		}
		repos[repo] = map[string]any{
			"stars":                meta.StargazersCount,
			"last_commit_days":     lastCommitDays,
			"open_issues":          meta.OpenIssuesCount,
			"archived":             meta.Archived,
			"recent_releases_180d": recentReleases,
		}
		consecutiveFailures = 0
	}
	if len(repos) == 0 {
		return 0, "", fmt.Errorf("GitHub 活跃度抓取全部失败（尝试 %d 个仓库；可能是限流，配置 GITHUB_TOKEN 重试）", maxRepos)
	}
	dataDate := now.Format("2006-01-02")
	if !validActivitySnapshotDate(dataDate) {
		return 0, "", fmt.Errorf("无效快照日期: %s", dataDate)
	}
	payload := activitySnapshotFile{DataDate: dataDate, Repos: repos}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return 0, "", err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(outPath), "activity-snapshot.*.tmp")
	if err != nil {
		return 0, "", err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return 0, "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return 0, "", err
	}
	_ = os.Chmod(tmpName, 0o644)
	if err := os.Rename(tmpName, outPath); err != nil {
		_ = os.Remove(tmpName)
		return 0, "", err
	}
	return len(repos), dataDate, nil
}
