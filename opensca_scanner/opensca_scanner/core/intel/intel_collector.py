"""多源漏洞情报采集与预警引擎。

定时从多个漏洞源（NVD、CNNVD、GitHub Advisory、OSV）拉取新漏洞，
与已扫描的组件进行版本范围匹配，自动生成风险发现并推送告警。
"""

import contextlib
import datetime
import json
import logging
import os
import re
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# ── 状态存储 ─────────────────────────────────

INTEL_STATE_DIR = Path("data/intel")
INTEL_STATE_DIR.mkdir(parents=True, exist_ok=True)

# 已知漏洞 id 集合的容量上限（用于增量判断，不是"漏洞库大小"）。
# 默认 5 万：按每 6 小时一轮、每轮几十条估算，够用数年；可用环境变量调整。
KNOWN_IDS_LIMIT_DEFAULT = 50_000
KNOWN_IDS_LIMIT_MIN = 1_000
# 状态接口里回传的 id 条数（仅供排查，不参与业务判断）
STATE_IDS_PREVIEW = 100


def known_ids_limit() -> int:
    """读取已知集合容量（环境变量可调；非法值回落默认）。"""
    raw = os.getenv("OPENSCA_INTEL_KNOWN_IDS_LIMIT", "").strip()
    if raw:
        try:
            return max(KNOWN_IDS_LIMIT_MIN, int(raw))
        except ValueError:
            logger.warning("OPENSCA_INTEL_KNOWN_IDS_LIMIT 非法（%s），使用默认 %d",
                           raw, KNOWN_IDS_LIMIT_DEFAULT)
    return KNOWN_IDS_LIMIT_DEFAULT

# ── 支持的漏洞源 ─────────────────────────────

VULN_SOURCES = {
    "nvd": {
        "name": "NVD",
        "base_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "enabled": True,
    },
    "github": {
        "name": "GitHub Advisory",
        "base_url": "https://api.github.com/advisories",
        "enabled": True,
    },
    "osv": {
        "name": "OSV",
        "base_url": "https://api.osv.dev/v1/query",
        "enabled": True,
        # 按「组件名+版本」查询，不是批量采集
        "role": "query",
    },
    "epss": {
        "name": "EPSS (FIRST)",
        # 公开接口；**再分发与使用条款需自行确认**（参见 docs/decisions 与差距评估）
        "base_url": "https://api.first.org/data/v1/epss",
        "enabled": True,
        # 给已有风险补利用概率分值，不产生新的情报条目
        "role": "enrich",
    },
    "kev": {
        "name": "CISA KEV",
        # 已知在野利用目录；公开数据，条款同样需确认
        "base_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "enabled": True,
        # 给已有风险打「在野利用」标记，不产生新的情报条目
        "role": "enrich",
    },
    # ── 国内源（2026-12-13）────────────────────────────────────────────
    # 为什么默认关闭：CNNVD / CNVD 官网都只有前端页面，数据来自未公开的内部接口，
    # 没有免费公开授权的 API。直接爬取既违反站点使用条款、接口也随时变更。
    # 因此做成**可配置适配器**：拿到授权数据服务或内部镜像后填 URL 即启用。
    "cnnvd": {
        "name": "CNNVD（中国国家信息安全漏洞库）",
        "base_url": "https://www.cnnvd.org.cn/",
        "enabled": False,
        "url_env": "CNNVD_API_URL",
        "token_env": "CNNVD_API_TOKEN",
        "note": "官网未开放免费公开 API；向 CNNVD 申请数据服务或配置内部镜像后填 "
                "CNNVD_API_URL（可选 CNNVD_API_TOKEN）即启用",
    },
    "cnvd": {
        "name": "CNVD（国家信息安全漏洞共享平台）",
        "base_url": "https://www.cnvd.org.cn/",
        "enabled": False,
        "url_env": "CNVD_API_URL",
        "token_env": "CNVD_API_TOKEN",
        "note": "官网有反爬保护且无公开 API；申请授权或配置内部镜像后填 "
                "CNVD_API_URL（可选 CNVD_API_TOKEN）即启用",
    },
}

# 国内漏洞库的等级用中文表述，需要映射到内部四级
# （未知/无法识别一律按 medium，与 _normalize_vuln 的既有兜底一致）
_CN_SEVERITY = {
    "超危": "critical", "严重": "critical", "极危": "critical", "致命": "critical",
    "critical": "critical",
    "高危": "high", "高": "high", "high": "high",
    "中危": "medium", "中": "medium", "中风险": "medium", "medium": "medium",
    "moderate": "medium",
    "低危": "low", "低": "low", "低风险": "low", "low": "low",
    "信息": "info", "提示": "info", "info": "info", "none": "info",
}

# 国内源的漏洞编号字段五花八门，按优先级逐个尝试
_ID_KEYS = ("cve_id", "cveId", "cve", "vuln_id", "vulnId", "id",
            "漏洞编号", "cnnvd_id", "cnnvdId", "cnvd_id", "cnvdId")
_TITLE_KEYS = ("name", "title", "vuln_name", "vulnName", "漏洞名称", "summary")
_DESC_KEYS = ("description", "desc", "detail", "漏洞描述", "summary", "content")
_SEVERITY_KEYS = ("severity", "level", "risk_level", "riskLevel", "危害等级", "等级")
_CVSS_KEYS = ("cvss", "cvss_score", "cvssScore", "score", "base_score")
_PUBLISHED_KEYS = ("published", "publish_time", "publishTime", "create_time",
                   "createTime", "发布时间", "date")
_PRODUCT_KEYS = ("affected_products", "affectedProducts", "products", "affected",
                 "受影响产品", "受影响组件")
_PACKAGES_KEYS = ("affected_packages", "affectedPackages", "packages")


def _first_value(item: dict[str, Any], keys: tuple[str, ...]) -> Any:
    """按优先级取第一个非空字段（国内源字段名不统一，靠多候选键兼容）。"""
    for key in keys:
        value = item.get(key)
        if value not in (None, "", [], {}):
            return value
    return ""


def _to_severity(raw: Any) -> str:
    """把中英文等级表述统一成内部四级。"""
    if raw is None:
        return "medium"
    text = str(raw).strip().lower()
    return _CN_SEVERITY.get(text, _CN_SEVERITY.get(text.replace("危", ""), "medium"))


def _to_float(raw: Any) -> float:
    try:
        return float(raw)
    except (TypeError, ValueError):
        return 0.0


def parse_version_range(range_text: Any) -> tuple[str, str]:
    """把 GitHub 的 ``">= 1.41.0, < 1.48.0"`` 解析成 (introduced, fixed)。

    为什么必须解析：``_check_version_in_range`` 以 ``introduced`` 是否为空作为
    跳过条件，原先把整段范围字符串塞进 ``type`` 字段、``introduced`` 留空，
    导致 GitHub advisory **永远匹配不上**任何组件（等于白采）。

    解析失败时返回 ("", "")，匹配逻辑自然跳过——不猜。
    """
    if not isinstance(range_text, str) or not range_text.strip():
        return "", ""
    introduced = ""
    fixed = ""
    for part in range_text.split(","):
        token = part.strip()
        if not token:
            continue
        for op in (">=", ">", "<=", "<", "="):
            if token.startswith(op):
                value = token[len(op):].strip()
                if not value:
                    break
                if op in (">=", ">"):
                    introduced = introduced or value
                else:
                    fixed = fixed or value
                break
    return introduced, fixed


def _get_with_retry(
    client: Any, url: str, *, params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None, attempts: int = 2,
    backoff_seconds: float = 0.5,
) -> Any:
    """GET 一次，网络层异常时重试 ``attempts`` 次。

    只重试网络异常（超时/连接重置/TLS 握手失败）——实测 NVD 出现过
    ``_ssl.c: handshake operation timed out``，重试一次通常就过。HTTP 状态码
    不做重试：4xx/5xx（含限流 429）重试只会更糟，交给调用方按状态码处理。
    """
    import time as _time

    last_error: Exception | None = None
    for attempt in range(1, max(1, attempts) + 1):
        try:
            return client.get(url, params=params, headers=headers)
        except Exception as exc:  # noqa: BLE001 - 网络异常类型因 httpx 版本而异
            last_error = exc
            if attempt >= attempts:
                break
            _time.sleep(backoff_seconds)
    raise last_error  # type: ignore[misc]


def _string_or_dict_identifier(value: Any) -> str:
    """GitHub 的 ``first_patched_version`` 有两种外形：字符串或 {identifier: ...}。"""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        return str(value.get("identifier") or "").strip()
    return ""


def source_enabled(source_key: str) -> bool:
    """运行期判定源是否启用：静态开关为真，或配置了数据接口 URL。

    为什么不直接把国内源写成 enabled=True：没有 URL 时请求必然失败，每轮采集
    都刷一条错误日志，还会让「采集成功但 0 条」难以排查。
    """
    source = VULN_SOURCES.get(source_key) or {}
    if source.get("enabled"):
        return True
    url_env = source.get("url_env")
    return bool(url_env and os.getenv(url_env, "").strip())


def sources_status() -> list[dict[str, Any]]:
    """各情报源的启用状态（供界面展示「哪些源在跑、哪些还没配」）。"""
    status = []
    for key, source in VULN_SOURCES.items():
        url_env = source.get("url_env", "")
        configured = bool(url_env and os.getenv(url_env, "").strip())
        status.append({
            "id": key,
            "name": source.get("name", key),
            "enabled": source_enabled(key),
            "configured": configured,
            # role 说明「这个源怎么参与」：collect=采集入库（会增加情报条目）；
            # query=按组件查询；enrich=给已有风险补 EPSS/KEV 字段。
            # 界面上不区分会让用户误以为 osv/epss/kev 也该产生"新增"。
            "role": source.get("role", "collect"),
            "url_env": url_env,
            "base_url": source.get("base_url", ""),
            "note": source.get("note", ""),
        })
    return status


class IntelCollector:
    """多源漏洞情报采集器。"""

    def __init__(self):
        self._http_client = httpx.Client(timeout=30, follow_redirects=True)

    # ── 公开 API ──────────────────────────────

    def collect_all(self, since: datetime.datetime | None = None) -> list[dict[str, Any]]:
        """从所有启用的源采集新漏洞。

        Args:
            since: 只采集此时间之后的漏洞

        Returns:
            漏洞列表
        """
        all_vulns: list[dict[str, Any]] = []

        if source_enabled("nvd"):
            try:
                vulns = self._fetch_nvd(since)
                all_vulns.extend(vulns)
                logger.info("NVD 采集到 %d 条漏洞", len(vulns))
            except Exception as e:
                logger.error("NVD 采集失败: %s", e)

        if source_enabled("github"):
            try:
                vulns = self._fetch_github_advisory(since)
                all_vulns.extend(vulns)
                logger.info("GitHub Advisory 采集到 %d 条漏洞", len(vulns))
            except Exception as e:
                logger.error("GitHub Advisory 采集失败: %s", e)

        # 国内源（默认关闭，配置 CNNVD_API_URL / CNVD_API_URL 后启用）
        for domestic_key in ("cnnvd", "cnvd"):
            if not source_enabled(domestic_key):
                continue
            try:
                vulns = self._fetch_domestic(domestic_key, since)
                all_vulns.extend(vulns)
                logger.info("%s 采集到 %d 条漏洞",
                            VULN_SOURCES[domestic_key]["name"], len(vulns))
            except Exception as e:
                logger.error("%s 采集失败: %s",
                             VULN_SOURCES[domestic_key]["name"], e)

        # 去重
        seen: set[str] = set()
        unique_vulns = []
        for v in all_vulns:
            vid = v.get("id", "")
            if vid and vid not in seen:
                seen.add(vid)
                unique_vulns.append(v)

        logger.info("多源采集完成，去重后共 %d 条漏洞", len(unique_vulns))
        return unique_vulns

    def match_components(
        self,
        vulnerabilities: list[dict[str, Any]],
        scanned_components: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """将新漏洞与已扫描组件进行版本范围匹配。

        Args:
            vulnerabilities: 新漏洞列表
            scanned_components: 已扫描组件列表 [{name, version, project_id, scan_id, ...}]

        Returns:
            匹配结果列表 [{vuln, component, matched}]
        """
        matches: list[dict[str, Any]] = []

        for vuln in vulnerabilities:
            affected = vuln.get("affected_packages", [])
            for pkg in affected:
                pkg_name = pkg.get("name", "").lower()
                affected_versions = pkg.get("versions", [])
                version_ranges = pkg.get("ranges", [])

                for comp in scanned_components:
                    comp_name = (comp.get("name") or "").lower()

                    # 包名匹配
                    if not self._match_package_name(pkg_name, comp_name):
                        continue

                    # 版本范围匹配
                    comp_version = comp.get("version", "")
                    if not comp_version:
                        continue

                    is_affected = self._check_version_in_range(
                        comp_version, affected_versions, version_ranges
                    )

                    if is_affected:
                        matches.append({
                            "vulnerability": vuln,
                            "component": comp,
                            "matched_package": pkg_name,
                            "matched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        })

        logger.info("版本匹配完成: %d 个匹配结果", len(matches))
        return matches

    def generate_findings(self, matches: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """从匹配结果生成风险发现。"""
        findings: list[dict[str, Any]] = []
        seen: set[str] = set()

        for match in matches:
            vuln = match["vulnerability"]
            comp = match["component"]
            key = f"{vuln.get('id', '')}@{comp.get('name', '')}@{comp.get('version', '')}"

            if key in seen:
                continue
            seen.add(key)

            findings.append({
                "id": vuln.get("id", ""),
                "cveId": vuln.get("id", ""),
                "title": vuln.get("summary", "") or vuln.get("name", ""),
                "severity_raw": vuln.get("severity", "medium"),
                "severity": self._severity_label(vuln.get("severity", "medium")),
                "description": vuln.get("description", ""),
                "recommendation": vuln.get("recommendation", ""),
                "component": comp.get("name", ""),
                "component_version": comp.get("version", ""),
                "project_id": comp.get("project_id", ""),
                "project": comp.get("project_name", "") or comp.get("project", ""),
                "scan_id": comp.get("scan_id", ""),
                "status": "待确认",
                "type": "CVE",
                "category": "vulnerability",
                "source": vuln.get("source", "intel"),
                "affectedVersion": vuln.get("affected_version", ""),
                "fixedVersion": vuln.get("fixed_version", ""),
                "extra_data": {
                    "cvss": vuln.get("cvss", 0),
                    "cwe_id": vuln.get("cwe_id", ""),
                    "intel_source": vuln.get("source", "unknown"),
                    "discovered_by": "intel_alert",
                },
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            })

        return findings

    def push_notifications(
        self,
        findings: list[dict[str, Any]],
        webhook_urls: dict[str, str] | None = None,
    ) -> dict[str, int]:
        """推送告警通知。

        Args:
            findings: 新生成的风险发现
            webhook_urls: {dingtalk: url, feishu: url, email: smtp_url}

        Returns:
            {sent: int, failed: int}
        """
        if not webhook_urls:
            webhook_urls = {
                "dingtalk": os.getenv("DINGTALK_WEBHOOK", ""),
                "feishu": os.getenv("FEISHU_WEBHOOK", ""),
            }

        sent = 0
        failed = 0

        for name, url in webhook_urls.items():
            if not url:
                continue
            try:
                if "dingtalk" in name:
                    self._push_dingtalk(url, findings)
                elif "feishu" in name:
                    self._push_feishu(url, findings)
                sent += 1
            except Exception as e:
                logger.error("推送 %s 失败: %s", name, e)
                failed += 1

        return {"sent": sent, "failed": failed}

    # ── 利用情报（EPSS / CISA KEV）──────────────

    def fetch_epss_scores(self, cve_ids: list[str]) -> dict[str, float]:
        """批量取 EPSS 评分（未来 30 天被利用概率，0~1）。

        为什么要它：CVSS 只回答“有多严重”，EPSS/KEV 才回答“**现在该先修哪个**”。
        取数失败返回已取到的部分（调用方据此保留原排序），不抛异常。

        Args:
            cve_ids: CVE 编号列表（大小写不敏感）

        Returns:
            ``{"CVE-2021-44228": 0.97, ...}``
        """
        source = VULN_SOURCES.get("epss") or {}
        if not source.get("enabled") or not cve_ids:
            return {}
        scores: dict[str, float] = {}
        normalized = [str(c).strip().upper() for c in cve_ids if str(c).strip()]
        for chunk in _chunks(normalized, 100):
            try:
                resp = self._http_client.get(source["base_url"], params={"cve": ",".join(chunk)})
                resp.raise_for_status()
                payload = resp.json()
            except Exception as exc:  # noqa: BLE001 - 情报取数不能影响扫描
                logger.warning("EPSS 取数失败（保留原排序）: %s", exc)
                return scores
            for item in payload.get("data") or []:
                cve = str(item.get("cve") or "").strip().upper()
                try:
                    score = float(item.get("epss"))
                except (TypeError, ValueError):
                    continue
                if cve:
                    scores[cve] = score
        return scores

    def fetch_kev_cves(self) -> set[str]:
        """取 CISA KEV（已知在野利用）CVE 集合；失败返回空集合。"""
        source = VULN_SOURCES.get("kev") or {}
        if not source.get("enabled"):
            return set()
        try:
            resp = self._http_client.get(source["base_url"])
            resp.raise_for_status()
            payload = resp.json()
        except Exception as exc:  # noqa: BLE001
            logger.warning("KEV 取数失败（保留原排序）: %s", exc)
            return set()
        return {
            str(item.get("cveID") or "").strip().upper()
            for item in (payload.get("vulnerabilities") or [])
            if item.get("cveID")
        }

    def enrich_with_exploit_intel(
        self, findings: list[dict[str, Any]], cve_key: str = "cve_id"
    ) -> dict[str, int]:
        """给 findings 补 ``epss_score`` / ``known_exploited`` / ``priority_hint``。

        为什么只补事实字段、不做硬排序：排序权重要涉及可达性、资产重要性等口径，
        属产品决策；把未定口径的权重写死在数据管道里，后续很难改。

        Args:
            findings: 漏洞类 finding 字典列表（就地补充）
            cve_key: finding 里 CVE 编号的字段名

        Returns:
            ``{"enriched": n, "kev_hits": m}``
        """
        stats = {"enriched": 0, "kev_hits": 0}
        if not findings:
            return stats
        cve_ids = [str(f.get(cve_key) or "").strip().upper() for f in findings]
        cve_ids = [c for c in cve_ids if c]
        if not cve_ids:
            return stats
        epss = self.fetch_epss_scores(cve_ids)
        kev = self.fetch_kev_cves()
        for finding in findings:
            cve = str(finding.get(cve_key) or "").strip().upper()
            if not cve:
                continue
            score = epss.get(cve)
            exploited = cve in kev
            if score is None and not exploited:
                continue
            if score is not None:
                finding["epss_score"] = score
            finding["known_exploited"] = exploited
            if exploited:
                finding["priority_hint"] = "critical"  # 在野利用 → 最优先
                stats["kev_hits"] += 1
            elif score is not None and score >= 0.1:
                finding["priority_hint"] = "high"
            else:
                finding["priority_hint"] = "normal"
            stats["enriched"] += 1
        logger.info("利用情报补全：%d 条（其中在野利用 %d 条）", stats["enriched"], stats["kev_hits"])
        return stats

    def cleanup(self):
        """清理资源。"""
        self._http_client.close()

    # ── 国内源采集（CNNVD / CNVD，可配置）────────────────

    def _fetch_domestic(
        self, source_key: str, since: datetime.datetime | None = None
    ) -> list[dict[str, Any]]:
        """从配置好的国内源接口采集漏洞。

        接口形态约定：返回 JSON 数组，或 `{data|items|results|vulns: [...]}` 之一。
        之所以不硬编码分页参数：不同授权服务的入参不同（有的 page/pageSize、有的
        offset/limit），把过滤交给用户配置的地址（通常已是内部网关）。

        **失败不静默**：抛给 collect_all 的 try/except 记 log，避免"看起来跑了
        但一条没采到"。
        """
        source = VULN_SOURCES.get(source_key) or {}
        url = os.getenv(source.get("url_env", ""), "").strip()
        if not url:
            return []
        token_env = source.get("token_env", "")
        token = os.getenv(token_env, "").strip() if token_env else ""

        headers = {"User-Agent": "OpenSCA-Intel/1.0", "Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        resp = _get_with_retry(self._http_client, url, headers=headers)
        if resp.status_code != 200:
            logger.warning("%s 接口返回 %d", source.get("name", source_key), resp.status_code)
            return []

        payload = resp.json()
        items = self._as_items(payload)
        results = []
        for item in items:
            if not isinstance(item, dict):
                continue
            normalized = self._normalize_domestic(item, source_key)
            if normalized.get("id"):
                results.append(normalized)
        return results

    @staticmethod
    def _as_items(payload: Any) -> list[Any]:
        """兼容多种响应外形：裸数组 / 常见包裹字段。"""
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            for key in ("data", "items", "results", "vulns", "list", "records"):
                value = payload.get(key)
                if isinstance(value, list):
                    return value
                # 有些服务把数组再包一层：{data: {list: [...]}}
                if isinstance(value, dict):
                    for inner in ("list", "items", "records"):
                        if isinstance(value.get(inner), list):
                            return value[inner]
        return []

    def _normalize_domestic(self, item: dict[str, Any], source_key: str) -> dict[str, Any]:
        """把国内源的一行映射成内部漏洞结构。

        **受影响组件缺失时 affected_packages 为空** —— 这样该漏洞只进情报库用于
        展示与计数，不会参与组件匹配、也就不会生成风险发现。宁可少报，不造假阳性。
        """
        raw_id = str(_first_value(item, _ID_KEYS)).strip()
        # 编号前缀化：CNNVD/CNVD 自己的编号（如 CNNVD-202601-1234）不与 CVE 冲突，
        # 但纯数字 id 必须加前缀，否则不同源之间会互相覆盖（去重按 id 做）
        vuln_id = raw_id
        if raw_id and not raw_id.upper().startswith(("CVE-", "CNNVD-", "CNVD-", "GHSA-")):
            vuln_id = f"{source_key.upper()}-{raw_id}"

        description = str(_first_value(item, _DESC_KEYS))
        title = str(_first_value(item, _TITLE_KEYS)) or description[:100]

        packages = _first_value(item, _PACKAGES_KEYS)
        affected_packages = packages if isinstance(packages, list) else []
        if not affected_packages:
            affected_packages = self._products_to_packages(
                _first_value(item, _PRODUCT_KEYS)
            )

        return self._normalize_vuln({
            "id": vuln_id,
            "source": source_key,
            "summary": title,
            "description": description,
            "severity": _to_severity(_first_value(item, _SEVERITY_KEYS)),
            "cvss": _to_float(_first_value(item, _CVSS_KEYS)),
            "published": str(_first_value(item, _PUBLISHED_KEYS)),
            "last_modified": str(_first_value(item, _PUBLISHED_KEYS)),
            "affected_packages": affected_packages,
        })

    @staticmethod
    def _looks_like_version(token: str) -> bool:
        """判断一个 token 是不是单纯版本号（2.17.0 / 3.x / v2 / 2026.01）。

        注意不能简单用「含数字」判断：log4j、http2、openssl3 这些**包名本身含数字**，
        按含数字丢弃会把最常见的组件名全过滤掉。
        """
        cleaned = token.strip().lower().lstrip("v")
        if not cleaned:
            return False
        # 至少三段式，或 x 通配，或纯数字
        return bool(
            re.fullmatch(r"\d+(\.\d+)*(\.?[x*])?", cleaned)
            or re.fullmatch(r"\d{4}\.\d{2}", cleaned)
        )

    @staticmethod
    def _products_to_packages(products: Any) -> list[dict[str, Any]]:
        """把「受影响产品」字符串/列表转成包结构。

        国内库常给「Apache Log4j 2.x」这类人类可读描述，没有版本范围。这里取
        **最后一个不像版本号的词**作为组件名（"Apache Log4j" → log4j），
        且 versions/ranges 留空——匹配逻辑对空版本范围返回 False，因此不会误报。
        """
        if not products:
            return []
        if isinstance(products, str):
            tokens = [t.strip() for t in products.replace("、", ",").split(",")]
        elif isinstance(products, list):
            tokens = [str(p).strip() for p in products if str(p).strip()]
        else:
            return []

        packages: list[dict[str, Any]] = []
        for token in tokens:
            words = [w for w in token.replace("/", " ").replace("(", " ").replace(")", " ").split() if w]
            candidate = ""
            for word in reversed(words):
                cleaned = word.strip("()（）,、;；:")
                if not cleaned or IntelCollector._looks_like_version(cleaned):
                    continue
                candidate = cleaned
                break
            if not candidate:
                continue
            # 去掉与版本号粘连的后缀（log4j-2.x → log4j）
            candidate = re.split(r"[-_]\d", candidate)[0]
            if len(candidate) < 2:
                continue
            packages.append({
                "name": candidate.lower(),
                "versions": [],
                "ranges": [],
            })
        return packages

    # ── NVD 采集 ──────────────────────────────

    def _fetch_nvd(self, since: datetime.datetime | None = None) -> list[dict[str, Any]]:
        """从 NVD API 2.0 采集新漏洞。"""
        params: dict[str, Any] = {"resultsPerPage": 50}
        if since:
            params["lastModStartDate"] = since.strftime("%Y-%m-%dT%H:%M:%S.000")
            params["lastModEndDate"] = datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.000"
            )

        api_key = os.getenv("NVD_API_KEY", "")
        headers = {"User-Agent": "OpenSCA-Intel/1.0"}
        if api_key:
            headers["apiKey"] = api_key

        resp = _get_with_retry(
            self._http_client,
            VULN_SOURCES["nvd"]["base_url"],
            params=params,
            headers=headers,
        )
        if resp.status_code != 200:
            logger.warning("NVD API 返回 %d", resp.status_code)
            return []

        data = resp.json()
        vulnerabilities = data.get("vulnerabilities", [])
        results = []
        for item in vulnerabilities:
            cve = item.get("cve", {})
            metrics = cve.get("metrics", {})
            cvss_v3 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {}) if metrics.get("cvssMetricV31") else {}
            cvss_v2 = metrics.get("cvssMetricV2", [{}])[0].get("cvssData", {}) if metrics.get("cvssMetricV2") else {}

            results.append(self._normalize_vuln({
                "id": cve.get("id", ""),
                "source": "nvd",
                "summary": (cve.get("descriptions") or [{}])[0].get("value", "") if cve.get("descriptions") else "",
                "description": (cve.get("descriptions") or [{}])[-1].get("value", "") if len(cve.get("descriptions", [])) > 1 else "",
                "severity": (cvss_v3 or cvss_v2).get("baseSeverity", "UNKNOWN").lower(),
                "cvss": (cvss_v3 or cvss_v2).get("baseScore", 0),
                "cwe_id": ((cve.get("weaknesses") or [{}])[0].get("description") or [{}])[0].get("value", "") if cve.get("weaknesses") else "",
                "published": cve.get("published", ""),
                "last_modified": cve.get("lastModified", ""),
                "affected_packages": self._extract_cpe_packages(cve),
            }))

        return results

    # ── GitHub Advisory 采集 ──────────────────

    def _fetch_github_advisory(self, since: datetime.datetime | None = None) -> list[dict[str, Any]]:
        """从 GitHub Advisory API 采集。"""
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "OpenSCA-Intel/1.0",
        }
        token = os.getenv("GITHUB_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"

        params: dict[str, Any] = {"per_page": 50, "type": "reviewed"}
        if since:
            # GitHub /advisories **不支持 since**（实测传与不传返回同一批），
            # 用 updated 做增量：只取上次采集后被修改过的 advisory。
            params["updated"] = ">=" + since.strftime("%Y-%m-%dT%H:%M:%SZ")

        resp = _get_with_retry(
            self._http_client,
            VULN_SOURCES["github"]["base_url"],
            params=params,
            headers=headers,
        )
        if resp.status_code != 200:
            logger.warning("GitHub Advisory API 返回 %d", resp.status_code)
            return []

        raw = resp.json()
        # 限流/错误时 GitHub 返回的是 {"message": "..."} 而不是数组
        advisories = raw if isinstance(raw, list) else []
        if not advisories and isinstance(raw, dict) and raw.get("message"):
            logger.warning("GitHub Advisory 返回非数组响应: %s", str(raw.get("message"))[:120])

        results = []
        for adv in advisories:
            if not isinstance(adv, dict):
                continue
            vuln_pkgs = []
            for vp in adv.get("vulnerabilities") or []:
                if not isinstance(vp, dict):
                    continue
                pkg = vp.get("package") or {}
                # 关键修复：把 ">= 1.41.0, < 1.48.0" 解析成 introduced/fixed，
                # 否则 introduced 为空会让匹配逻辑直接跳过（等于白采）
                introduced, fixed = parse_version_range(vp.get("vulnerable_version_range"))
                first_patched = _string_or_dict_identifier(vp.get("first_patched_version"))
                vuln_pkgs.append({
                    "name": pkg.get("name", ""),
                    "ecosystem": pkg.get("ecosystem", ""),
                    "versions": [],
                    "ranges": [{
                        "type": "ECOSYSTEM",
                        "range": vp.get("vulnerable_version_range", ""),
                        "introduced": introduced,
                        # 优先用解析出的 fixed，缺失时退回 first_patched_version
                        "fixed": fixed or first_patched,
                    }],
                })

            cwe_id = ""
            cwes = adv.get("cwes")
            if isinstance(cwes, list) and cwes:
                first_cwe = cwes[0]
                if isinstance(first_cwe, dict):
                    cwe_id = str(first_cwe.get("cwe_id") or "")
                elif isinstance(first_cwe, str):
                    cwe_id = first_cwe

            cvss_obj = adv.get("cvss") if isinstance(adv.get("cvss"), dict) else {}

            results.append(self._normalize_vuln({
                "id": adv.get("ghsa_id", ""),
                "source": "github",
                "summary": adv.get("summary", ""),
                "description": adv.get("description", ""),
                "severity": (adv.get("severity") or "").lower(),
                "cvss": cvss_obj.get("score") or 0,
                "cwe_id": cwe_id,
                "published": adv.get("published_at", ""),
                "last_modified": adv.get("updated_at", ""),
                "affected_packages": vuln_pkgs,
                "fixed_version": (vuln_pkgs[0]["ranges"][0]["fixed"]) if vuln_pkgs and vuln_pkgs[0]["ranges"] else "",
                "recommendation": "Upgrade to patched version",
            }))

        return results

    # ── OSV 采集 ──────────────────────────────

    def query_osv(self, package_name: str, version: str, ecosystem: str = "") -> list[dict[str, Any]]:
        """查询 OSV 数据库中指定包/版本的漏洞。"""
        payload = {"package": {"name": package_name}}
        if ecosystem:
            payload["package"]["ecosystem"] = ecosystem
        if version:
            payload["version"] = version

        try:
            resp = self._http_client.post(
                VULN_SOURCES["osv"]["base_url"],
                json=payload,
            )
            if resp.status_code == 200:
                data = resp.json()
                vulns = data.get("vulns", [])
                return [self._normalize_vuln({
                    "id": v.get("id", ""),
                    "source": "osv",
                    "summary": (v.get("summary") or ""),
                    "description": (v.get("details") or ""),
                    "severity": self._extract_osv_severity(v),
                    "cvss": self._extract_osv_cvss(v),
                    "affected_version": version,
                    "fixed_version": self._extract_osv_fixed(v, package_name),
                    "affected_packages": [{
                        "name": package_name,
                        "versions": [version],
                        "ranges": [],
                    }],
                }) for v in vulns]
        except Exception as e:
            logger.warning("OSV 查询失败 %s@%s: %s", package_name, version, e)
        return []

    # ── 辅助方法 ──────────────────────────────

    @staticmethod
    def _normalize_vuln(raw: dict[str, Any]) -> dict[str, Any]:
        """统一漏洞数据格式。"""
        return {
            "id": raw.get("id", ""),
            "source": raw.get("source", "unknown"),
            "name": raw.get("summary", "")[:200],
            "summary": raw.get("summary", ""),
            "description": raw.get("description", ""),
            "severity": raw.get("severity", "medium").lower().replace("unknown", "medium"),
            "cvss": float(raw.get("cvss", 0) or 0),
            "cwe_id": raw.get("cwe_id", ""),
            "published": raw.get("published", ""),
            "last_modified": raw.get("last_modified", ""),
            "affected_packages": raw.get("affected_packages", []),
            "affected_version": raw.get("affected_version", ""),
            "fixed_version": raw.get("fixed_version", ""),
            "recommendation": raw.get("recommendation", ""),
        }

    @staticmethod
    def _severity_label(severity: str) -> str:
        mapping = {
            "critical": "极危", "high": "高危", "medium": "中危",
            "low": "低危", "info": "信息",
        }
        return mapping.get(severity.lower(), "中危")

    @staticmethod
    def _match_package_name(pkg_name: str, comp_name: str) -> bool:
        """包名匹配（支持精确匹配和子串匹配）。"""
        if not pkg_name or not comp_name:
            return False
        pkg_lower = pkg_name.lower()
        comp_lower = comp_name.lower()
        return pkg_lower == comp_lower or pkg_lower in comp_lower or comp_lower in pkg_lower

    @staticmethod
    def _check_version_in_range(
        version: str, affected_versions: list[str], ranges: list[dict[str, Any]]
    ) -> bool:
        """检查版本是否在受影响范围内。"""
        # 精确匹配
        if version in affected_versions:
            return True

        # 范围匹配（简化版）
        for r in ranges:
            r.get("type", "")
            introduced = r.get("introduced", "")
            fixed = r.get("fixed", "")

            if not introduced:
                continue

            # 简单的版本比较
            try:
                v_parts = [int(x) for x in version.split(".")]
                intro_parts = [int(x) for x in introduced.split(".")]
                if fixed:
                    fixed_parts = [int(x) for x in fixed.split(".")]
                    if v_parts >= intro_parts and v_parts < fixed_parts:
                        return True
                else:
                    if v_parts >= intro_parts:
                        return True
            except (ValueError, IndexError):
                pass

        return False

    @staticmethod
    def _extract_cpe_packages(cve: dict[str, Any]) -> list[dict[str, Any]]:
        """从 CVE 数据中提取受影响包（CPE 格式）。"""
        packages = []
        configurations = cve.get("configurations", [])
        for config in configurations:
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpe = match.get("criteria", "")
                    # 解析 CPE 获取产品名和版本
                    parts = cpe.split(":")
                    if len(parts) >= 5:
                        vendor = parts[3]
                        product = parts[4]
                        version = parts[5]
                        if product and product != "*":
                            packages.append({
                                "name": f"{vendor}:{product}",
                                "versions": [version] if version and version != "*" else [],
                                "ranges": [{
                                    "type": "cpe",
                                    "introduced": match.get("versionStartIncluding", ""),
                                    "fixed": match.get("versionEndExcluding", ""),
                                }],
                            })
        return packages

    @staticmethod
    def _extract_osv_severity(vuln: dict[str, Any]) -> str:
        for sev in vuln.get("severity", []):
            if sev.get("type") == "CVSS_V3":
                score = float(sev.get("score", 0))
                if score >= 9.0:
                    return "critical"
                if score >= 7.0:
                    return "high"
                if score >= 4.0:
                    return "medium"
                return "low"
        return "medium"

    @staticmethod
    def _extract_osv_cvss(vuln: dict[str, Any]) -> float:
        for sev in vuln.get("severity", []):
            try:
                return float(sev.get("score", 0))
            except (ValueError, TypeError):
                pass
        return 0.0

    @staticmethod
    def _extract_osv_fixed(vuln: dict[str, Any], pkg_name: str) -> str:
        for affected in vuln.get("affected", []):
            if affected.get("package", {}).get("name", "") == pkg_name:
                for r in affected.get("ranges", []):
                    for event in r.get("events", []):
                        if "fixed" in event:
                            return event["fixed"]
        return ""

    # ── 消息推送 ──────────────────────────────

    @staticmethod
    def _push_dingtalk(webhook_url: str, findings: list[dict[str, Any]]) -> None:
        """推送钉钉群机器人消息。"""
        total = len(findings)
        critical = sum(1 for f in findings if f.get("severity_raw") == "critical")
        high = sum(1 for f in findings if f.get("severity_raw") == "high")

        title = f"🔔 OpenSCA 漏洞预警：发现 {total} 个新风险"
        items = "\n".join(
            f"- [{f.get('severity', '?')}] {f.get('title', '')} 影响 {f.get('component', '')}"
            for f in findings[:10]
        )
        if total > 10:
            items += f"\n... 及另外 {total - 10} 条"

        markdown = f"## {title}\n\n**严重**: 极危 {critical} / 高危 {high}\n\n{items}"

        payload = {
            "msgtype": "markdown",
            "markdown": {"title": title, "text": markdown},
        }
        httpx.post(webhook_url, json=payload, timeout=10)

    @staticmethod
    def _push_feishu(webhook_url: str, findings: list[dict[str, Any]]) -> None:
        """推送飞书群机器人消息。"""
        total = len(findings)
        critical = sum(1 for f in findings if f.get("severity_raw") == "critical")

        title = f"OpenSCA 漏洞预警：发现 {total} 个新风险"
        content_lines = [f"极危: {critical}, 总计: {total}"]
        for f in findings[:20]:
            content_lines.append(f"{f.get('severity', '?')} | {f.get('title', '')} | {f.get('component', '')}")

        payload = {
            "msg_type": "interactive",
            "card": {
                "header": {"title": {"tag": "plain_text", "content": title}, "template": "red" if critical > 0 else "orange"},
                "elements": [{"tag": "markdown", "content": "\n".join(content_lines)}],
            },
        }
        httpx.post(webhook_url, json=payload, timeout=10)


# ── 状态管理 ─────────────────────────────────


def get_intel_state() -> dict[str, Any]:
    """获取情报采集状态。"""
    state_file = INTEL_STATE_DIR / "state.json"
    if state_file.exists():
        try:
            return json.loads(state_file.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {"last_collect_time": None, "last_vuln_ids": []}


def save_intel_state(state: dict[str, Any]) -> None:
    """保存情报采集状态。

    紧凑序列化（不带 indent）：已知集合放大到 5 万条后，缩进会多占约 30% 空间，
    而这个文件每 6 小时整份重写一次——纯浪费 IO。
    """
    state_file = INTEL_STATE_DIR / "state.json"
    state_file.write_text(
        json.dumps(state, ensure_ascii=False, separators=(",", ":"), default=str)
    )


# ── 定时任务入口 ─────────────────────────────


def intel_state_view() -> dict[str, Any]:
    """对外暴露的情报状态：**不回传整份已知 id 列表**。

    为什么：spring 每 60 秒拉一次该接口（能力中心自动刷新），5 万条 id 会让响应
    接近 1MB，纯属浪费带宽与解析开销。业务只需要「最后采集时间」与「已知条数」；
    最近 100 个 id 留给排查用。
    """
    state = get_intel_state()
    ids = state.get("last_vuln_ids") or []
    return {
        "last_collect_time": state.get("last_collect_time"),
        "known_ids_count": len(ids),
        "known_ids_limit": known_ids_limit(),
        "last_vuln_ids": ids[-STATE_IDS_PREVIEW:],
    }


def run_intel_cycle(scanned_components: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """执行一次完整的情报采集→匹配→告警流程。"""
    collector = IntelCollector()
    try:
        state = get_intel_state()
        last_time = state.get("last_collect_time")
        since = None
        if last_time:
            with contextlib.suppress(ValueError, TypeError):
                since = datetime.datetime.fromisoformat(last_time.replace("Z", "+00:00"))

        # 1. 采集
        collected = collector.collect_all(since)
        if not collected:
            logger.info("无新漏洞")
            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            state["last_collect_time"] = now
            save_intel_state(state)
            return {"new_vulns": 0, "matches": 0, "findings_created": 0, "notifications": 0}

        # 1b. 与已知集合比对，得到**真正首次见到**的漏洞。
        # 为什么需要：GitHub 每轮会回同一批最新 advisory（无有效增量参数时），
        # 若把"采到多少"当成"新增多少"，界面就会永远显示同一批重复条目。
        known_ids = list(dict.fromkeys(state.get("last_vuln_ids", []) or []))
        known_set = set(known_ids)
        new_vulns = [v for v in collected if v.get("id") and v["id"] not in known_set]
        if not new_vulns:
            logger.info("本次采集 %d 条，均为已知漏洞（无新增）", len(collected))
            state["last_collect_time"] = datetime.datetime.now(
                datetime.timezone.utc).isoformat()
            save_intel_state(state)
            return {"new_vulns": 0, "matches": 0, "findings_created": 0, "notifications": 0}
        logger.info("本次采集 %d 条，其中新增 %d 条", len(collected), len(new_vulns))

        # 2. 匹配
        components = scanned_components or []
        matches = collector.match_components(new_vulns, components)

        # 3. 生成风险发现
        findings = collector.generate_findings(matches)

        # 4. 创建风险发现入库
        if findings and components:
            _persist_intel_findings(findings)

        # 5. 推送通知
        notif_result = collector.push_notifications(findings)

        # 6. 更新状态
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        state["last_collect_time"] = now
        # 去重（保持插入顺序）后再截断：重复追加会让 2000 这个上限变成"假的容量",
        # 实际只记录了不到 2000 个不同漏洞
        new_ids = [v["id"] for v in new_vulns if v.get("id")]
        merged_ids = list(dict.fromkeys(known_ids + new_ids))
        limit = known_ids_limit()
        state["last_vuln_ids"] = merged_ids[-limit:]
        logger.info("已知漏洞累计 %d 条（上限 %d，可用 OPENSCA_INTEL_KNOWN_IDS_LIMIT 调整）",
                    len(state["last_vuln_ids"]), limit)
        save_intel_state(state)

        return {
            "new_vulns": len(new_vulns),
            "matches": len(matches),
            "findings_created": len(findings),
            "notifications": notif_result.get("sent", 0),
        }
    finally:
        collector.cleanup()


def _persist_intel_findings(findings: list[dict[str, Any]]) -> None:
    """将情报发现的漏洞**合并**写入扫描存储。

    为什么必须合并而不是直接 set_findings：``set_findings`` 的实现是把
    ``item["findings"]`` **整体替换**为传入列表。原来逐条调用
    ``set_findings(scan_id, [finding])`` 会把该扫描**已有的风险发现全部清空**，
    只剩最后写入的那一条——属于静默数据丢失。

    这里先读出已有发现，按 id 合并（情报发现优先覆盖同 id），再一次性写回。
    """
    try:
        from opensca_scanner.service.db import create_storage

        storage = create_storage()
        by_scan: dict[str, list[dict[str, Any]]] = {}
        for finding in findings:
            scan_id = finding.get("scan_id", "")
            if scan_id:
                by_scan.setdefault(scan_id, []).append(finding)

        for scan_id, batch in by_scan.items():
            item = storage.get(scan_id) or {}
            existing = item.get("findings") or []
            # 按 id 合并：保留原有发现，同 id 用情报发现覆盖（信息更新更完整）
            merged: dict[str, dict[str, Any]] = {}
            for old in existing:
                key = str(old.get("id") or "")
                if key:
                    merged[key] = old
            for new in batch:
                key = str(new.get("id") or "")
                if key:
                    merged[key] = new
            storage.set_findings(scan_id, list(merged.values()))
        logger.info("已将 %d 条情报发现合并入库（%d 个扫描）", len(findings), len(by_scan))
    except Exception as e:
        logger.error("情报发现入库失败: %s", e)


def _chunks(items: list[str], size: int) -> list[list[str]]:
    """按 size 切块：EPSS 的 ``cve=`` 参数走 URL，批量过大会撞长度限制。"""
    return [items[i : i + size] for i in range(0, len(items), size)]
