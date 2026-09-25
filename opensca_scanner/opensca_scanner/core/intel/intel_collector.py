"""多源漏洞情报采集与预警引擎。

定时从多个漏洞源（NVD、CNNVD、GitHub Advisory、OSV）拉取新漏洞，
与已扫描的组件进行版本范围匹配，自动生成风险发现并推送告警。
"""

import contextlib
import datetime
import json
import logging
import os
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# ── 状态存储 ─────────────────────────────────

INTEL_STATE_DIR = Path("data/intel")
INTEL_STATE_DIR.mkdir(parents=True, exist_ok=True)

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
    },
    "epss": {
        "name": "EPSS (FIRST)",
        # 公开接口；**再分发与使用条款需自行确认**（参见 docs/decisions 与差距评估）
        "base_url": "https://api.first.org/data/v1/epss",
        "enabled": True,
    },
    "kev": {
        "name": "CISA KEV",
        # 已知在野利用目录；公开数据，条款同样需确认
        "base_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "enabled": True,
    },
}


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

        if VULN_SOURCES.get("nvd", {}).get("enabled", False):
            try:
                vulns = self._fetch_nvd(since)
                all_vulns.extend(vulns)
                logger.info("NVD 采集到 %d 条漏洞", len(vulns))
            except Exception as e:
                logger.error("NVD 采集失败: %s", e)

        if VULN_SOURCES.get("github", {}).get("enabled", False):
            try:
                vulns = self._fetch_github_advisory(since)
                all_vulns.extend(vulns)
                logger.info("GitHub Advisory 采集到 %d 条漏洞", len(vulns))
            except Exception as e:
                logger.error("GitHub Advisory 采集失败: %s", e)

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

        resp = self._http_client.get(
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
            params["since"] = since.strftime("%Y-%m-%dT%H:%M:%SZ")

        resp = self._http_client.get(
            VULN_SOURCES["github"]["base_url"],
            params=params,
            headers=headers,
        )
        if resp.status_code != 200:
            logger.warning("GitHub Advisory API 返回 %d", resp.status_code)
            return []

        advisories = resp.json() if isinstance(resp.json(), list) else []
        results = []
        for adv in advisories:
            vuln_pkgs = []
            for vp in adv.get("vulnerabilities", []):
                pkg = vp.get("package", {})
                vuln_pkgs.append({
                    "name": pkg.get("name", ""),
                    "ecosystem": pkg.get("ecosystem", ""),
                    "versions": [],
                    "ranges": [{
                        "type": vp.get("vulnerable_version_range", ""),
                        "introduced": "",
                        "fixed": (vp.get("first_patched_version") or {}).get("identifier", ""),
                    }],
                })

            results.append(self._normalize_vuln({
                "id": adv.get("ghsa_id", ""),
                "source": "github",
                "summary": adv.get("summary", ""),
                "description": adv.get("description", ""),
                "severity": (adv.get("severity") or "").lower(),
                "cvss": (adv.get("cvss", {}) or {}).get("score", 0),
                "cwe_id": ((adv.get("cwes") or [{}])[0]).get("cwe_id", "") if adv.get("cwes") else "",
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
    """保存情报采集状态。"""
    state_file = INTEL_STATE_DIR / "state.json"
    state_file.write_text(json.dumps(state, ensure_ascii=False, indent=2, default=str))


# ── 定时任务入口 ─────────────────────────────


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
        new_vulns = collector.collect_all(since)
        if not new_vulns:
            logger.info("无新漏洞")
            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            state["last_collect_time"] = now
            save_intel_state(state)
            return {"new_vulns": 0, "matches": 0, "findings_created": 0, "notifications": 0}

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
        new_ids = [v["id"] for v in new_vulns[:1000]]
        state["last_vuln_ids"] = (state.get("last_vuln_ids", []) + new_ids)[-2000:]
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
    """将情报发现的漏洞持久化到扫描存储。"""
    try:
        from opensca_scanner.service.db import create_storage

        storage = create_storage()
        for finding in findings:
            scan_id = finding.get("scan_id", "")
            if scan_id:
                storage.set_findings(scan_id, [finding])
        logger.info("已将 %d 条情报发现入库", len(findings))
    except Exception as e:
        logger.error("情报发现入库失败: %s", e)


def _chunks(items: list[str], size: int) -> list[list[str]]:
    """按 size 切块：EPSS 的 ``cve=`` 参数走 URL，批量过大会撞长度限制。"""
    return [items[i : i + size] for i in range(0, len(items), size)]
