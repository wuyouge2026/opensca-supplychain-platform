#!/usr/bin/env python3
"""libpack 知识库刷新（G-03/R-05）—— 包模块形态。

由 scripts/ops/refresh_libpack.py（薄 CLI 壳）与 Celery beat 任务
``refresh_libpack_task`` 共同复用；源清单、schema 映射与重试策略见脚本头部注释。
""""""libpack 知识库刷新管线（G-03）。

为什么需要：libpack 内 eol-db/license_db/malicious_packages/cn_vuln_db 均为 demo 规模
（4–5KB、个位数条目），与行业情报库不可比。本脚本把可公开获取的权威源刷新为平台
libpack 的既有 schema（不改变消费方代码），并预取 KEV/EPSS 供漏洞优先级（G-04）使用。

源清单（每源独立失败，不影响其他源）：
  eol        endoflife.date /api/all.json        → platform/eol-db.json
  spdx       SPDX license-list-data licenses.json → platform/license_db.json
  malicious  OSV MALICIOUS 批量 zip               → platform/malicious_packages.json
  kev        CISA KEV JSON feed                   → platform/kev.json
  epss       FIRST EPSS 当前全量 CSV（gzip）       → platform/epss-top.json（默认 Top 50k）
  activity   GitHub REST API（种子仓库活跃度）     → platform/activity-snapshot.json（D-01）

cn_vuln_db.json（CNNVD/CNVD 无公开批量源）支持 --merge-cnvuln <file> 从本地导出合并，
字段与平台 schema 一致（vendor/product/version_range/cve_id/cnnvd_id/cnvd_id/...）。

用法（标准库，无第三方依赖）：
  python refresh_libpack.py --out libpack-refresh-out            # 全部源
  python refresh_libpack.py --only kev epss --out out            # 指定源
  python refresh_libpack.py --target /opt/opensca/libpack/next   # 直接写入挂载目录
产物结构：platform/{eol-db,license_db,malicious_packages,kev,epss-top}.json + manifest-update.json
"""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import time
import urllib.request
import zipfile
from pathlib import Path

USER_AGENT = "opensca-libpack-refresh/1.0"
TIMEOUT = 60
EPSS_TOP_DEFAULT = 50000


def _http(url: str, attempts: int = 3) -> bytes:
    """带重试的 GET（实测：出口代理对部分域名存在间歇性 TLS EOF）。"""
    last: Exception | None = None
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return resp.read()
        except Exception as exc:  # noqa: BLE001
            last = exc
            if i + 1 < attempts:
                time.sleep(2 * (i + 1))
    raise last if last else RuntimeError("http failed")


# ── eol：endoflife.date → 平台 schema ──────────────────────────────

# endoflife.date 上与平台生态/OS 相关的产品（实测 /api/all.json 仅返回名字列表，需逐产品取周期）
EOL_PRODUCTS = {
    "pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven",
    "debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine",
    "redhat": "rhel", "centos": "centos", "rocky-linux": "rocky-linux",
    "amazon-linux": "amazon-linux", "php": "php", "net": "dotnet",
    "rails": "rails",
}


def map_eol(product_name: str, cycles: list[dict]) -> list[dict]:
    """把单产品的 endoflife.date 周期映射为平台 eol-db schema。

    仅保留已 EOL 或 90 天内将 EOL 的周期；形态防御：字段缺失/日期非法规整跳过。
    """
    eco = EOL_PRODUCTS.get(product_name, product_name or "unknown")
    out: list[dict] = []
    for cycle in cycles or []:
        if not isinstance(cycle, dict):
            continue
        eol = cycle.get("eol") or ""
        if not eol:
            continue
        try:
            eol_ts = time.mktime(time.strptime(str(eol)[:10], "%Y-%m-%d"))
        except ValueError:
            continue
        if eol_ts > time.time() + 90 * 86400:
            continue
        out.append({
            "ecosystem": eco,
            "package": product_name,
            "version": str(cycle.get("cycle") or ""),
            "max_safe_version": str(cycle.get("latest") or ""),
            "eol_date": str(eol)[:7],
            "reason": f"{product_name} {cycle.get('cycle') or ''} 已于 {str(eol)[:10]} 结束支持（来源 endoflife.date）",
        })
    return out


def fetch_eol_entries() -> list[dict]:
    """逐产品拉取 endoflife.date 周期并映射（单产品失败不影响其余）。"""
    names = json.loads(_http("https://endoflife.date/api/all.json").decode("utf-8"))
    wanted = [n for n in (names or []) if n in EOL_PRODUCTS]
    out: list[dict] = []
    for name in wanted:
        try:
            product = json.loads(_http(f"https://endoflife.date/api/{name}.json").decode("utf-8"))
            out.extend(map_eol(name, product))
        except Exception as exc:  # noqa: BLE001
            print(f"[libpack] eol        产品 {name} 跳过: {exc}")
    return out


# ── spdx：license-list → 平台 schema ──────────────────────────────

PERMISSIVE_IDS = {
    "MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-1.1", "Apache-2.0", "ISC",
    "Zlib", "Unlicense", "CC0-1.0", "WTFPL", "PostgreSQL", "Python-2.0",
    "Artistic-2.0", "MS-PL", "NCSA", "BSD-3-Clause-Clear", "0BSD",
}
COPYLEFT_STRONG = {
    "GPL-1.0-only", "GPL-2.0-only", "GPL-3.0-only", "AGPL-1.0-only",
    "AGPL-3.0-only", "SSPL-1.0", "EUPL-1.1", "EUPL-1.2",
}
COPYLEFT_WEAK = {
    "LGPL-2.0-only", "LGPL-2.1-only", "LGPL-3.0-only", "MPL-1.0", "MPL-1.1",
    "MPL-2.0", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "MPL-2.0-no-copyleft-exception",
}


def categorize(spdx_id: str, details: dict) -> tuple[str, list]:
    """按家族给出平台 category 与 restrictions（保守：无法判定时归 other）。"""
    if spdx_id in PERMISSIVE_IDS:
        return "permissive", []
    if spdx_id in COPYLEFT_STRONG:
        return "restrictive", ["strong-copyleft", "network-copyleft" if spdx_id.startswith("AGPL") or spdx_id == "SSPL-1.0" else "share-source"]
    if spdx_id in COPYLEFT_WEAK:
        return "restrictive", ["weak-copyleft"]
    if details.get("isOsiApproved"):
        return "permissive", []
    if details.get("isDeprecatedLicenseId"):
        return "deprecated", []
    return "other", []


def map_spdx(licenses_json: dict, keep_existing: list[dict] | None = None) -> list[dict]:
    """SPDX 官方清单 → 平台 license_db.json schema；保留既有条目的中文描述。"""
    # 防御式过滤：调用方传进来的"既有条目"历史上有过裸列表/字典包装两种形态，
    # 非 dict 项一律跳过（否则 e.get 直接抛 AttributeError，整个刷新失败）。
    existing = {
        e.get("spdx_id"): e
        for e in (keep_existing or [])
        if isinstance(e, dict) and e.get("spdx_id")
    }
    out: list[dict] = []
    for lic in (licenses_json or {}).get("licenses") or []:
        spdx_id = lic.get("licenseId") or ""
        if not spdx_id:
            continue
        category, restrictions = categorize(spdx_id, lic)
        old = existing.get(spdx_id)
        out.append({
            "spdx_id": spdx_id,
            "name": (old or {}).get("name") or lic.get("name") or spdx_id,
            "category": (old or {}).get("category") or category,
            "osi_approved": bool(lic.get("isOsiApproved")),
            "description": (old or {}).get("description") or f"SPDX 官方许可证：{lic.get('name') or spdx_id}",
            "restrictions": (old or {}).get("restrictions") or restrictions,
        })
    return out


# ── malicious：OSV MALICIOUS 批量 zip → 平台 schema ────────────────

# OSV 批量导出按生态分 zip（实测 MALICIOUS/all.zip 不存在，逐生态拉取）
OSV_MALICIOUS_ECOSYSTEMS = ("npm", "PyPI", "go", "Maven", "crates.io", "RubyGems", "Packagist", "NuGet")


def fetch_osv_malicious_entries(max_entries: int = 0) -> list[dict]:
    """逐生态拉取 OSV 恶意包批量导出并映射（单生态失败不影响其余）。"""
    out: list[dict] = []
    for eco in OSV_MALICIOUS_ECOSYSTEMS:
        if max_entries and len(out) >= max_entries:
            break
        try:
            data = _http(f"https://storage.googleapis.com/osv-vulnerabilities/{eco}/all.zip")
            out.extend(map_osv_malicious(data, (max_entries - len(out)) if max_entries else 0))
            print(f"[libpack] malicious    生态 {eco}: 累计 {len(out)}")
        except Exception as exc:  # noqa: BLE001
            print(f"[libpack] malicious    生态 {eco} 跳过: {exc}")
    return out


def map_osv_malicious(zip_bytes: bytes, max_entries: int = 0) -> list[dict]:
    """OSV 批量导出 → 平台 schema。**只收恶意包公告（ID 以 MAL- 开头）**。

    为什么必须过滤：``osv-vulnerabilities/<eco>/all.zip`` 是该生态的**全部**公告，
    CVE/GHSA 也在内。不过滤就会把"有漏洞的合法包"当成恶意包——任务 90 实测：
    canvas 命中真实 DoS 公告 GHSA-vpq5-4rc8-c222、is-url 命中 ReDoS、
    node-fetch/pdfjs-dist/tesseract.js 各命中一条普通漏洞公告，5 条 critical 全是
    误报，而且会淹没真正的恶意包告警。OSV 的恶意包公告 ID 统一是
    ``MAL-YYYY-NNNN``，按前缀即可分开两类。
    """
    out: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            try:
                adv = json.loads(z.read(name).decode("utf-8", "replace"))
            except (ValueError, zipfile.BadZipFile):
                continue
            # 只保留恶意包公告（MAL-*）；普通漏洞公告由 CVE 维度负责，不在此重复
            if not str(adv.get("id", "")).upper().startswith("MAL-"):
                continue
            affected = adv.get("affected") or []
            for a in affected:
                pkg = a.get("package") or {}
                eco = (pkg.get("ecosystem") or "").lower()
                pname = pkg.get("name") or ""
                if not pname:
                    continue
                out.append({
                    "name": pname,
                    "product": pname,
                    "type": "osv-malicious",
                    "language": eco,
                    "target": "",
                    "description": (adv.get("summary") or adv.get("details") or "OSV 收录的恶意包")[:300],
                    "severity": "critical",
                    "source": "OSV-MALICIOUS",
                    "reference": f"https://osv.dev/vulnerability/{adv.get('id', '')}",
                })
                break
            if max_entries and len(out) >= max_entries:
                break
    return out


# ── kev / epss：供漏洞优先级（G-04）消费 ───────────────────────────

def map_kev(feed: dict) -> dict:
    vulns = feed.get("vulnerabilities") or []
    return {
        "dateReleased": feed.get("dateReleased") or "",
        "count": feed.get("count") or len(vulns),
        "cves": [
            {
                "cve": v.get("cveID"),
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "dateAdded": v.get("dateAdded"),
                "knownRansomware": v.get("knownRansomwareCampaignUse") == "Known",
            }
            for v in vulns
        ],
    }


def map_epss(csv_gz: bytes, top: int = EPSS_TOP_DEFAULT) -> dict:
    rows = []
    with gzip.open(io.BytesIO(csv_gz), "rt", encoding="utf-8", newline="") as f:
        # 首行为注释（#header: ...），第二行为表头 cve,epss,percentile
        lines = [ln for ln in f if not ln.startswith("#")]
    reader = csv.DictReader(io.StringIO("".join(lines)))
    for row in reader:
        try:
            rows.append({"cve": row["cve"], "epss": float(row["epss"]), "percentile": float(row["percentile"])})
        except (KeyError, ValueError):
            continue
    rows.sort(key=lambda r: r["epss"], reverse=True)
    return {"generated": "", "count": len(rows[:top]), "scores": rows[:top]}


# ── activity：GitHub API → activity-snapshot（D-01） ─────────────

# D-01 实测（扫描 #90）：libpack 缺 platform/activity-snapshot.json，
# enable_activity_check 开启时 ACTIVITY_SCORE_001 全程 0 产出（WARNING
# 规则数据文件未就绪）。本源抓取种子仓库的 GitHub 维护活跃度指标，落为
# 消费方既有的 {dataDate, repos:{owner/repo:{stars,last_commit_days,
# open_issues,archived,recent_releases_180d}}} 快照 schema。
# 匿名配额 60 次/小时（每仓 2 请求 → 种子约 120 仓一小时封顶）；
# 配置 GITHUB_TOKEN 后配额 5000 次/小时。
_ACTIVITY_SEED_REPOS: list[str] = [
    # 前端/Node 生态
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
    # Python 生态
    "python/cpython", "pypa/pip", "python-poetry/poetry", "pypa/setuptools",
    "psf/requests", "aio-libs/aiohttp", "encode/httpx", "encode/starlette",
    "fastapi/fastapi", "pallets/flask", "django/django", "pydantic/pydantic",
    "sqlalchemy/sqlalchemy", "celery/celery", "redis/redis-py",
    "pandas-dev/pandas", "numpy/numpy", "scipy/scipy", "scikit-learn/scikit-learn",
    "pallets/click", "pytest-dev/pytest",
    "yaml/pyyaml", "psycopg/psycopg2",
    # Java/JVM 生态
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
    # Go 生态
    "golang/go", "golang/net", "grpc/grpc-go", "gin-gonic/gin",
    "gorilla/mux", "redis/go-redis", "go-sql-driver/mysql",
    "lib/pq", "jackc/pgx", "spf13/cobra", "spf13/viper",
    "sirupsen/logrus", "uber-go/zap", "go-gorm/gorm",
    # Rust 生态
    "rust-lang/rust", "serde-rs/serde", "tokio-rs/tokio", "clap-rs/clap",
    "hyperium/hyper", "seanmonstar/reqwest", "actix/actix-web",
    # 基础设施/云原生
    "kubernetes/kubernetes", "docker/compose", "moby/moby", "containerd/containerd",
    "helm/helm", "istio/istio", "prometheus/prometheus", "grafana/grafana",
    "nginx/nginx", "apache/httpd", "haproxy/haproxy", "envoyproxy/envoy",
    "hashicorp/terraform", "hashicorp/vault", "ansible/ansible",
    "aquasecurity/trivy", "aboutcode-org/scancode-toolkit", "returntocorp/semgrep",
]


def fetch_activity_snapshot(token: str = "", max_repos: int = 200) -> dict:
    """抓取种子仓库的活跃度指标，生成 activity-snapshot payload。

    Args:
        token: GitHub token（可选；匿名配额 60/h，种子表控制在 max_repos 内）
        max_repos: 最多抓取的仓库数

    Returns:
        {"dataDate": "YYYY-MM-DD", "repos": {...}}；单仓库失败静默跳过，
        全部失败时抛 RuntimeError（调用方按源失败处理，不阻塞其他源）。
    """
    import datetime as _dt

    repos: dict[str, dict] = {}
    tried = 0
    consecutive_failures = 0
    for repo in _ACTIVITY_SEED_REPOS[:max_repos]:
        tried += 1
        # 匿名配额 60/h（共享出口 IP 更低）：连续失败大概率是限流，
        # 继续打只会白耗请求并可能触发更严封禁，提前收手保住已有成果
        if consecutive_failures >= 5:
            break
        try:
            headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            req = urllib.request.Request(
                f"https://api.github.com/repos/{repo}", headers=headers)
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                meta = json.loads(resp.read().decode("utf-8"))
            pushed = str(meta.get("pushed_at") or "")
            if pushed:
                try:
                    pushed_ts = time.mktime(time.strptime(pushed[:10], "%Y-%m-%d"))
                    last_commit_days = max(0, int((time.time() - pushed_ts) / 86400))
                except ValueError:
                    last_commit_days = 365
            else:
                last_commit_days = 365
            # 最近 180 天发布数：releases API 首页按时间倒序，逐条数日期
            recent_releases = 0
            req2 = urllib.request.Request(
                f"https://api.github.com/repos/{repo}/releases?per_page=100",
                headers=headers)
            with urllib.request.urlopen(req2, timeout=TIMEOUT) as resp2:
                releases = json.loads(resp2.read().decode("utf-8"))
            cutoff = time.time() - 180 * 86400
            for rel in releases or []:
                if not isinstance(rel, dict):
                    continue
                pub = str(rel.get("published_at") or "")
                if not pub:
                    continue
                try:
                    if time.mktime(time.strptime(pub[:10], "%Y-%m-%d")) >= cutoff:
                        recent_releases += 1
                except ValueError:
                    continue
            repos[repo] = {
                "stars": int(meta.get("stargazers_count") or 0),
                "last_commit_days": last_commit_days,
                "open_issues": int(meta.get("open_issues_count") or 0),
                "archived": bool(meta.get("archived")),
                "recent_releases_180d": recent_releases,
            }
        except Exception:  # noqa: BLE001 —— 单仓库失败（含 404/限流）不阻塞整表
            consecutive_failures += 1
            continue
        consecutive_failures = 0
    if not repos:
        raise RuntimeError(
            f"GitHub 活跃度抓取全部失败（尝试 {tried}；可能是限流，配置 GITHUB_TOKEN 重试）")
    return {
        "dataDate": _dt.date.today().isoformat(),
        "repos": repos,
    }


# ── cn_vuln_db 合并 ────────────────────────────────────────────────

def merge_cn_vuln(current: list[dict], extra: list[dict]) -> list[dict]:
    """按 (vendor, product, cve_id/cnnvd_id/cnvd_id) 去重合并（新数据优先）。"""
    def key(e: dict) -> tuple:
        return (e.get("vendor", ""), e.get("product", ""), e.get("cve_id", ""),
                e.get("cnnvd_id", ""), e.get("cnvd_id", ""))
    merged = {key(e): e for e in (current or [])}
    for e in extra or []:
        merged[key(e)] = e
    return list(merged.values())


# ── 主流程 ─────────────────────────────────────────────────────────

def run(out_dir: Path, only: list[str], libpack_root: Path | None,
        merge_cnvuln: Path | None, epss_top: int, max_malicious: int,
        activity_max_repos: int = 200) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    platform_dir = out_dir / "platform"
    platform_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, str] = {}
    want = set(only)

    if "eol" in want:
        try:
            data = fetch_eol_entries()
            (platform_dir / "eol-db.json").write_text(
                json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            results["eol"] = f"OK {len(data)} 条"
        except Exception as exc:  # noqa: BLE001 —— 单源失败不阻塞其他源
            results["eol"] = f"FAIL {exc}"

    if "spdx" in want:
        try:
            existing: list[dict] = []
            src = libpack_root / "platform" / "license_db.json" if libpack_root else Path(
                "opensca_scanner/opensca_scanner/rules/license_db.json")
            if src.exists():
                loaded = json.loads(src.read_text(encoding="utf-8"))
                # 库文件有两种历史形态：裸列表，或 {source, fetched_at, licenses:[...]} 包装。
                # 直接迭代 dict 会拿到键名（str），map_spdx 里 e.get(...) 就炸——
                # 这正是 2026-12-08 刷新 spdx 报 "'str' object has no attribute 'get'" 的原因。
                if isinstance(loaded, dict):
                    existing = loaded.get("licenses") or []
                elif isinstance(loaded, list):
                    existing = loaded
            # 实测：raw.githubusercontent.com 在部分出口被 TLS 干扰，改用官方 spdx.org 直连
            data = map_spdx(json.loads(_http(
                "https://spdx.org/licenses/licenses.json"
            ).decode("utf-8")), existing)
            # 保持包装形态写回：消费方（_load_json_db）两种都认，但 fetched_at 是运维判断
            # "这份库什么时候拉的"的唯一依据，不能丢。
            (platform_dir / "license_db.json").write_text(
                json.dumps(
                    {
                        "source": "spdx.org",
                        "fetched_at": time.strftime("%Y-%m-%d"),
                        "licenses": data,
                    },
                    ensure_ascii=False,
                    indent=1,
                ),
                encoding="utf-8")
            results["spdx"] = f"OK {len(data)} 条"
        except Exception as exc:  # noqa: BLE001
            results["spdx"] = f"FAIL {exc}"

    if "malicious" in want:
        try:
            data = fetch_osv_malicious_entries(max_malicious)
            (platform_dir / "malicious_packages.json").write_text(
                json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            results["malicious"] = f"OK {len(data)} 条"
        except Exception as exc:  # noqa: BLE001
            results["malicious"] = f"FAIL {exc}"

    if "kev" in want:
        try:
            data = map_kev(json.loads(_http(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            ).decode("utf-8")))
            (platform_dir / "kev.json").write_text(
                json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            results["kev"] = f"OK {data.get('count', 0)} 条"
        except Exception as exc:  # noqa: BLE001
            results["kev"] = f"FAIL {exc}"

    if "epss" in want:
        try:
            data = map_epss(_http("https://epss.cyentia.com/epss_scores-current.csv.gz"), epss_top)
            (platform_dir / "epss-top.json").write_text(
                json.dumps(data, ensure_ascii=False), encoding="utf-8")
            results["epss"] = f"OK Top{data.get('count', 0)}"
        except Exception as exc:  # noqa: BLE001
            results["epss"] = f"FAIL {exc}"

    if "activity" in want:
        # D-01：ACTIVITY_SCORE_001 的离线数据源（断网现场不可用 GitHub API 时的唯一出数口）
        try:
            data = fetch_activity_snapshot(
                token=os.environ.get("GITHUB_TOKEN", ""),
                max_repos=activity_max_repos,
            )
            (platform_dir / "activity-snapshot.json").write_text(
                json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            results["activity"] = (
                f"OK {len(data.get('repos', {}))} 仓库 (dataDate={data.get('dataDate')})")
        except Exception as exc:  # noqa: BLE001
            results["activity"] = f"FAIL {exc}"

    if merge_cnvuln:
        try:
            current: list[dict] = []
            src = libpack_root / "platform" / "cn_vuln_db.json" if libpack_root else Path(
                "opensca_scanner/opensca_scanner/rules/cn_vuln_db.json")
            if src.exists():
                current = json.loads(src.read_text(encoding="utf-8"))
            extra = json.loads(merge_cnvuln.read_text(encoding="utf-8"))
            data = merge_cn_vuln(current, extra)
            (platform_dir / "cn_vuln_db.json").write_text(
                json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            results["cn_vuln"] = f"OK 合并后 {len(data)} 条"
        except Exception as exc:  # noqa: BLE001
            results["cn_vuln"] = f"FAIL {exc}"

    (out_dir / "manifest-update.json").write_text(json.dumps({
        "refreshedAt": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "results": results,
        "note": "将 platform/ 覆盖到 libpack 的 current/platform/ 后重启扫描服务生效",
    }, ensure_ascii=False, indent=1), encoding="utf-8")

    for k, v in results.items():
        print(f"[libpack] {k:<10} {v}")
    # 返回 results 字典（celery 任务取汇总；CLI 薄壳负责转退出码）
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="libpack 知识库刷新管线")
    ap.add_argument("--out", default="libpack-refresh-out", help="输出目录")
    ap.add_argument("--only", nargs="*",
                    default=["eol", "spdx", "malicious", "kev", "epss", "activity"])
    ap.add_argument("--target", default="", help="直接写入的 libpack 根目录（挂载点）")
    ap.add_argument("--libpack-root", default="", help="读取既有库的根（合并保留中文描述用）")
    ap.add_argument("--merge-cnvuln", default="", help="本地 cn_vuln_db 导出文件（合并）")
    ap.add_argument("--epss-top", type=int, default=EPSS_TOP_DEFAULT)
    ap.add_argument("--max-malicious", type=int, default=0, help="0=不限制")
    ap.add_argument("--activity-max-repos", type=int, default=200,
                    help="活跃度快照最多抓取的仓库数（D-01）")
    args = ap.parse_args()

    out = Path(args.target) if args.target else Path(args.out)
    libpack_root = Path(args.libpack_root) if args.libpack_root else None
    merge = Path(args.merge_cnvuln) if args.merge_cnvuln else None
    return run(out, set(args.only) or {"eol"}, libpack_root, merge,
               args.epss_top, args.max_malicious, args.activity_max_repos)


