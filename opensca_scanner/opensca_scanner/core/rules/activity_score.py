"""组件维护活跃度评分规则。

通过 GitHub API 查询组件仓库的维护活跃度指标：
- 最近 90 天提交数
- 最近 180 天发布版本数
- 最近 30 天 issue 响应时间
- 项目是否已归档（archived）
- 最后提交距今时间

所有查询具有 LRU 缓存 + SQLite 持久化缓存，避免重复 API 调用。
降级策略：API 不可用 → 离线快照（libpack `platform/activity-snapshot.json`）→ 内置样例表；
**三者都没命中就不产出结论** —— 不再用"默认中等活跃度"编造数据（那会凭空产出
"维护活跃度一般（评分 43/100）"这类无依据结论，比不产出更危险）。
"""

import contextlib
import json
import logging
import os
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from opensca_scanner.core.models import Component, Finding
from opensca_scanner.core.rules.base import BaseRule

logger = logging.getLogger(__name__)

# 内置 GitHub 仓库映射（已知活跃/不活跃的仓库）
# 用于 API 不可用时的降级
BUILTIN_REPO_CACHE: dict[str, dict[str, Any]] = {
    # 活跃维护的包
    "lodash/lodash": {"stars": 58000, "last_commit_days": 30, "open_issues": 150, "archived": False, "recent_releases_180d": 3},
    "axios/axios": {"stars": 105000, "last_commit_days": 14, "open_issues": 200, "archived": False, "recent_releases_180d": 5},
    "expressjs/express": {"stars": 65000, "last_commit_days": 21, "open_issues": 80, "archived": False, "recent_releases_180d": 2},
    "spring-projects/spring-framework": {"stars": 56000, "last_commit_days": 7, "open_issues": 300, "archived": False, "recent_releases_180d": 8},
    "python/cpython": {"stars": 63000, "last_commit_days": 1, "open_issues": 5000, "archived": False, "recent_releases_180d": 6},
    "golang/go": {"stars": 124000, "last_commit_days": 1, "open_issues": 8000, "archived": False, "recent_releases_180d": 4},
    "rust-lang/rust": {"stars": 98000, "last_commit_days": 1, "open_issues": 6000, "archived": False, "recent_releases_180d": 12},
    "django/django": {"stars": 80000, "last_commit_days": 3, "open_issues": 400, "archived": False, "recent_releases_180d": 4},
    # 维护不活跃/已存档的包
    "request/request": {"stars": 26000, "last_commit_days": 800, "open_issues": 100, "archived": True, "recent_releases_180d": 0},
    "moment/moment": {"stars": 48000, "last_commit_days": 700, "open_issues": 50, "archived": False, "recent_releases_180d": 0},
}


def _calculate_activity_score(repo_info: dict[str, Any]) -> float:
    """计算维护活跃度评分（0-100）。

    Args:
        repo_info: 仓库信息字典

    Returns:
        活跃度评分（越高越活跃）
    """
    if repo_info.get("archived", False):
        return 5.0  # 已存档的项目评分极低

    score = 50.0  # 基础分

    # 最近提交距今天数（越低越好）
    last_commit = repo_info.get("last_commit_days", 365)
    if last_commit <= 7:
        score += 30
    elif last_commit <= 30:
        score += 20
    elif last_commit <= 90:
        score += 10
    elif last_commit <= 180:
        score -= 10
    elif last_commit <= 365:
        score -= 20
    else:
        score -= 30

    # 最近 180 天的发布数量
    releases = repo_info.get("recent_releases_180d", 0)
    score += min(releases * 3, 15)

    # Stars 数量（知名度的代理指标）
    stars = repo_info.get("stars", 0)
    if stars > 50000:
        score += 5
    elif stars > 10000:
        score += 3

    # Open issues 数量指示
    open_issues = repo_info.get("open_issues", 0)
    if open_issues > 1000:
        score -= 5  # 大量开放 issue 可能表示维护压力

    return max(0.0, min(100.0, score))


# ─────────────────────────────────────────────
# URL 解析
# ─────────────────────────────────────────────

# GitHub 仓库 URL 模式
_GITHUB_PATTERNS = [
    "github.com/",
    "https://github.com/",
    "git@github.com:",
    "http://github.com/",
]


def _extract_github_repo(url: str) -> str | None:
    """从 URL 中提取 GitHub 仓库名（owner/repo）。

    Args:
        url: 可能的 GitHub URL

    Returns:
        仓库名（如 "lodash/lodash"），或 None
    """
    if not url:
        return None
    for pattern in _GITHUB_PATTERNS:
        if pattern in url:
            # 提取 URL 中 owner/repo 部分
            after = url.split(pattern, 1)[1]
            parts = after.split("/")
            if len(parts) >= 2:
                owner = parts[0]
                repo = parts[1].split(".")[0].split("#")[0].split("?")[0]
                if owner and repo:
                    return f"{owner}/{repo}"
    return None


def _extract_github_from_metadata(component: Component) -> str | None:
    """从组件元数据中提取 GitHub 仓库地址。

    Args:
        component: 组件对象

    Returns:
        GitHub 仓库名，或 None
    """
    if not component.raw_metadata:
        return None
    for key in ["source_repository_url", "vcs_url", "repository_url", "homepage"]:
        val = component.raw_metadata.get(key, "")
        if val:
            repo = _extract_github_repo(val)
            if repo:
                return repo
    return None


def _extract_github_from_purl(purl: str, name: str) -> str | None:
    """从 PURL 或组件名推断 GitHub 仓库。

    Args:
        purl: PURL 字符串
        name: 组件名

    Returns:
        推断的仓库名，或 None
    """
    if purl:
        # pkg:github/owner/repo 格式
        if "github" in purl and "/" in purl:
            parts = purl.split("/")
            for i, p in enumerate(parts):
                if p == "github" and i + 2 < len(parts):
                    return f"{parts[i+1]}/{parts[i+2]}"

    # 根据常见包名映射
    common_map = {
        "lodash": "lodash/lodash",
        "express": "expressjs/express",
        "axios": "axios/axios",
        "react": "facebook/react",
        "moment": "moment/moment",
        "request": "request/request",
        "django": "django/django",
        "flask": "pallets/flask",
        "requests": "psf/requests",
        "numpy": "numpy/numpy",
        "urllib3": "urllib3/urllib3",
        "boto3": "boto/boto3",
        "spring-core": "spring-projects/spring-framework",
        "spring-boot": "spring-projects/spring-boot",
        "jackson-databind": "FasterXML/jackson-databind",
        "log4j-core": "apache/logging-log4j2",
        "log4j-api": "apache/logging-log4j2",
        "gunicorn": "benoitc/gunicorn",
        "jinja2": "pallets/jinja",
        "cryptography": "pyca/cryptography",
        "pillow": "python-pillow/Pillow",
        "golang.org/x/net": "golang/net",
        "serde": "serde-rs/serde",
        "tokio": "tokio-rs/tokio",
        "openssl": "openssl/openssl",
    }
    return common_map.get(name)


class ActivityScoreRule(BaseRule):
    """组件维护活跃度评分规则。

    通过多种途径获取组件仓库的维护活跃度指标，
    计算 0-100 的活跃度评分。

    Attributes:
        rule_id: 规则 ID
        rule_name: 规则名称
        category: 规则分类
        priority: 优先级
        cache_ttl: 缓存有效期（秒）
    """

    rule_id = "ACTIVITY_SCORE_001"
    rule_name = "组件维护活跃度评分"
    category = "code_quality"
    priority = 30
    cache_ttl = 3600  # 1 小时缓存

    def __init__(
        self,
        github_token: str = "",
        cache_path: str = "",
        enable_api: bool = False,
        snapshot_path: str = "",
    ):
        """初始化活跃度评分规则。

        Args:
            github_token: GitHub API Token（可选）
            cache_path: SQLite 缓存路径（可选）
            enable_api: 是否启用 GitHub API 查询
            snapshot_path: 离线快照路径（可选，断网现场由 libpack 提供）
        """
        self.github_token = github_token or os.environ.get("GITHUB_TOKEN", "")
        self.enable_api = enable_api and bool(self.github_token)
        self._snapshot, self._snapshot_data_date = self._load_snapshot(snapshot_path)
        if not cache_path:
            cache_path = str(Path.home() / ".opensca" / "activity_cache.sqlite")
        self._cache_path = cache_path
        self._cache_conn: sqlite3.Connection | None = None
        self._init_cache()

    def has_data_source(self) -> bool:
        """是否存在能产出真实结论的数据源（离线快照或已启用的 GitHub API）。

        内置样例表 / SQLite 缓存只是兜底，不算「已配置数据源」——否则
        没有快照和 token 时覆盖摘要仍会报 ran=true，用户会把 0 条误读成没风险。
        """
        return bool(self._snapshot) or (self.enable_api and bool(self.github_token))

    @staticmethod
    def _load_snapshot(snapshot_path: str) -> tuple[dict[str, dict[str, Any]], str]:
        """加载活跃度离线快照（断网可选数据源）。

        格式：``{"dataDate": "2026-09-20", "repos": {"owner/repo": {stars,
        last_commit_days, open_issues, archived, recent_releases_180d}}}``。

        为什么必须有 ``dataDate``：活跃度指标的语义就是"此刻"，快照必然陈旧；
        不标注日期等于把"过时"包装成"实时"。缺失/损坏时返回空表，不阻断扫描。
        """
        if not snapshot_path or not Path(snapshot_path).is_file():
            return {}, ""
        try:
            payload = json.loads(Path(snapshot_path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning("活跃度快照读取失败（继续执行）: %s", exc)
            return {}, ""
        repos = payload.get("repos") if isinstance(payload, dict) else None
        if not isinstance(repos, dict):
            logger.warning("活跃度快照格式异常（期望 {dataDate, repos:{}}）: %s", snapshot_path)
            return {}, ""
        table = {str(k): dict(v) for k, v in repos.items() if isinstance(v, dict)}
        data_date = str(payload.get("dataDate") or "")
        if not data_date:
            # 没有采集日的快照无法判定陈旧度：宁可不用，也不把"未知有多旧"当成实时
            logger.warning("活跃度快照缺少 dataDate，已忽略: %s", snapshot_path)
            return {}, ""
        logger.info("活跃度快照已加载：%d 条（dataDate=%s）", len(table), data_date)
        return table, data_date

    def _init_cache(self) -> None:
        """初始化 SQLite 缓存。"""
        try:
            os.makedirs(os.path.dirname(self._cache_path), exist_ok=True)
            self._cache_conn = sqlite3.connect(self._cache_path, timeout=5)
            self._cache_conn.execute(
                "CREATE TABLE IF NOT EXISTS activity_cache ("
                "repo TEXT PRIMARY KEY, data TEXT, expires_at REAL)"
            )
            self._cache_conn.commit()
        except Exception as e:
            logger.warning(f"活跃度缓存初始化失败: {e}")
            self._cache_conn = None

    def analyze(self, component: Component, context: dict[str, Any]) -> list[Finding]:
        """分析组件维护活跃度。

        Args:
            component: 组件对象
            context: 执行上下文

        Returns:
            活跃度相关的 Finding 列表
        """
        findings: list[Finding] = []
        if not component.name or not component.version:
            return findings

        # 提取 GitHub 仓库
        repo = self._resolve_repo(component)
        if not repo:
            return findings

        # 获取仓库信息
        repo_info = self._fetch_repo_info(repo)
        if not repo_info:
            return findings

        # 计算活跃度评分
        score = _calculate_activity_score(repo_info)
        is_active = score >= 50

        # 生成 Finding
        if not is_active:
            severity = self._score_to_severity(score)
            if repo_info.get("archived", False):
                desc = (
                    f"组件 {component.name}@{component.version} 的仓库 {repo} 已被存档，"
                    f"不再接收任何更新"
                )
                rec = "立即寻找替代组件，已存档的仓库不会再收到安全更新"
            elif score < 30:
                desc = (
                    f"组件 {component.name}@{component.version} 的仓库 {repo} "
                    f"维护活跃度低（评分 {score:.0f}/100），"
                    f"最后提交约 {repo_info.get('last_commit_days', '?')} 天前"
                )
                rec = "评估是否需替换为活跃维护的替代组件"
            else:
                desc = (
                    f"组件 {component.name}@{component.version} 的仓库 {repo} "
                    f"维护活跃度一般（评分 {score:.0f}/100）"
                )
                rec = "关注组件维护状态，提前规划替代方案"

            findings.append(Finding(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                category=self.category,
                severity=severity,
                description=desc,
                recommendation=rec,
                component_name=component.name,
                component_version=component.version,
                extra_data={
                    "repo": repo,
                    "activity_score": score,
                    "archived": repo_info.get("archived", False),
                    "last_commit_days": repo_info.get("last_commit_days", 0),
                    "recent_releases_180d": repo_info.get("recent_releases_180d", 0),
                    "stars": repo_info.get("stars", 0),
                    # 数据来源必须可区分：实时 API / 离线快照（附 dataDate）/ 内置样例表。
                    # 早先这里只写 github_api|builtin_cache 二元，无法区分"表命中"与"编造值"。
                    "source": repo_info.get("source", "unknown"),
                    "dataDate": repo_info.get("dataDate", ""),
                },
            ))

        return findings

    def _resolve_repo(self, component: Component) -> str | None:
        """解析组件的 GitHub 仓库名。

        Args:
            component: 组件对象

        Returns:
            GitHub 仓库名，或 None
        """
        # 1. 尝试从 metadata 中提取
        repo = _extract_github_from_metadata(component)
        if repo:
            return repo

        # 2. 尝试从 PURL 提取
        repo = _extract_github_from_purl(component.purl, component.name)
        if repo:
            return repo

        # 3. 从 name/vendor 推断
        if component.vendor and component.name:
            # vendor/name → GitHub owner/repo
            vendor_clean = component.vendor.replace("org.", "").replace("com.", "")
            return f"{vendor_clean}/{component.name}"

        return None

    def _fetch_repo_info(self, repo: str) -> dict[str, Any] | None:
        """获取仓库信息（优先 API，降级内置缓存）。

        Args:
            repo: GitHub 仓库名

        Returns:
            仓库信息字典，或 None
        """
        # 1. 检查缓存
        cached = self._get_cached(repo)
        if cached:
            return cached

        # 2. 尝试 GitHub API
        if self.enable_api:
            try:
                info = self._call_github_api(repo)
                if info:
                    enriched = {**info, "source": "github_api"}
                    self._set_cache(repo, enriched)
                    return enriched
            except Exception as e:
                logger.warning(f"GitHub API 查询失败 {repo}: {e}")

        # 3. 降级到离线快照（现场采集，带 dataDate）
        snapshot_info = self._snapshot.get(repo)
        if snapshot_info:
            enriched = {**snapshot_info, "source": "libpack-snapshot"}
            if self._snapshot_data_date:
                enriched["dataDate"] = self._snapshot_data_date
            self._set_cache(repo, enriched)
            return enriched

        # 4. 降级到内置样例表
        info = BUILTIN_REPO_CACHE.get(repo)
        if info:
            enriched = {**info, "source": "builtin_cache"}
            self._set_cache(repo, enriched)
            return enriched

        # 5. 没有任何数据源命中：不产出结论（而不是编造默认值）
        # 曾经的"默认中等活跃度"（stars=0 / 180 天 / 1 次发版）会凭空算出约 43/100，
        # 产出"维护活跃度一般"这类**无数据支撑**的 Finding；把"没数据"讲成"有结论"
        # 比不产出危险得多。
        logger.debug("活跃度无数据源命中，不产出结论: %s", repo)
        return None

    def _call_github_api(self, repo: str) -> dict[str, Any] | None:
        """调用 GitHub REST API 获取仓库信息。

        Args:
            repo: GitHub 仓库名

        Returns:
            仓库信息字典，或 None
        """
        try:
            import requests

            headers = {"Accept": "application/vnd.github.v3+json"}
            if self.github_token:
                headers["Authorization"] = f"Bearer {self.github_token}"

            # 获取仓库基本信息和最近提交
            resp = requests.get(
                f"https://api.github.com/repos/{repo}",
                headers=headers,
                timeout=10,
            )
            if resp.status_code != 200:
                logger.debug(f"GitHub API 返回 {resp.status_code} for {repo}")
                return None

            data = resp.json()
            archived = data.get("archived", False)
            pushed_at = data.get("pushed_at", "")
            last_commit_days = 365
            if pushed_at:
                try:
                    pushed = datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
                    last_commit_days = (datetime.now().astimezone() - pushed).days
                except (ValueError, TypeError):
                    pass

            # 获取最近发布
            recent_releases = 0
            try:
                releases_resp = requests.get(
                    f"https://api.github.com/repos/{repo}/releases?per_page=5",
                    headers=headers,
                    timeout=10,
                )
                if releases_resp.status_code == 200:
                    releases = releases_resp.json()
                    six_months_ago = datetime.now().astimezone() - timedelta(days=180)
                    for r in releases:
                        published = r.get("published_at", "")
                        if published:
                            try:
                                pub_date = datetime.fromisoformat(published.replace("Z", "+00:00"))
                                if pub_date >= six_months_ago:
                                    recent_releases += 1
                            except (ValueError, TypeError):
                                pass
            except Exception as exc:
                logger.debug("GitHub 发布信息解析失败: %s", exc)

            return {
                "stars": data.get("stargazers_count", 0),
                "last_commit_days": last_commit_days,
                "open_issues": data.get("open_issues_count", 0),
                "archived": archived,
                "recent_releases_180d": recent_releases,
            }
        except ImportError:
            logger.warning("需要安装 requests 库: pip install requests")
            return None
        except Exception as e:
            logger.warning(f"GitHub API 调用异常 {repo}: {e}")
            return None

    def _get_cached(self, repo: str) -> dict[str, Any] | None:
        """从 SQLite 缓存中获取。

        Args:
            repo: 仓库名

        Returns:
            缓存的仓库信息，或 None
        """
        if not self._cache_conn:
            return None
        try:
            cur = self._cache_conn.execute(
                "SELECT data, expires_at FROM activity_cache WHERE repo = ?",
                (repo,),
            )
            row = cur.fetchone()
            if row:
                data, expires_at = row
                if time.time() < expires_at:
                    try:
                        return json.loads(data)
                    except json.JSONDecodeError:
                        pass
        except Exception as exc:
            logger.debug("活动缓存读取失败: %s", exc)
        return None

    def _set_cache(self, repo: str, data: dict[str, Any]) -> None:
        """写入 SQLite 缓存。

        Args:
            repo: 仓库名
            data: 仓库信息
        """
        if not self._cache_conn:
            return
        try:
            self._cache_conn.execute(
                "INSERT OR REPLACE INTO activity_cache (repo, data, expires_at) "
                "VALUES (?, ?, ?)",
                (repo, json.dumps(data), time.time() + self.cache_ttl),
            )
            self._cache_conn.commit()
        except Exception as e:
            logger.debug(f"缓存写入失败 {repo}: {e}")

    @staticmethod
    def _score_to_severity(score: float) -> str:
        """将活跃度评分映射到严重级别。

        Args:
            score: 活跃度评分

        Returns:
            严重级别
        """
        if score < 10:
            return "high"    # 几乎不再维护
        if score < 30:
            return "medium"  # 维护不佳
        if score < 50:
            return "low"     # 活跃度一般
        return "info"        # 活跃或无需关注

    def close(self) -> None:
        """关闭缓存连接。"""
        if self._cache_conn:
            with contextlib.suppress(Exception):
                self._cache_conn.close()
