"""企业级 Dashboard 路由。

提供跨项目风险聚合数据，包括：
- 全局 KPI 统计
- 风险趋势（按天）
- TOP N 高风险项目
- 许可证合规率
- 严重级别分布
"""

import logging
from datetime import datetime, timedelta
from typing import Any

logger = logging.getLogger(__name__)


def build_dashboard_data() -> dict[str, Any]:
    """构建 Dashboard 聚合数据。

    从存储中聚合所有项目的扫描结果，返回：
    - KPI: 项目/扫描/资产/发现/平均评分/合规率
    - severity_distribution: 严重级别分布
    - trend: 过去 7 天趋势
    - top_risk_projects: TOP5 高风险项目
    - license_distribution: 许可证分布
    - generated_at: 生成时间

    Returns:
        Dashboard 数据字典（无 FastAPI 依赖，可独立测试）
    """
    try:
        from opensca_scanner.service.fastapi_app import _storage
    except Exception:
        # 没有 _storage 时返回空数据
        return _empty_dashboard()

    storage = _storage
    scans = storage.list_all()
    assets = storage.list_assets()
    findings = storage.list_findings()
    projects = storage.list_projects()

    scan_items = {sid: info for sid, info in scans.items() if not sid.startswith("_")}
    asset_items = [a for a in assets if not a.get("id", "").startswith("_")]
    finding_items = [f for f in findings if not f.get("id", "").startswith("_")]
    project_items = [p for p in projects if not p.get("project_id", "").startswith("_")]

    total_projects = len(project_items) or len(set(
        info.get("project_name", info.get("project_id", ""))
        for info in scan_items.values()
    ))
    total_scans = len(scan_items)
    total_assets = len(asset_items)
    total_findings = len(finding_items)

    # 风险分布
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in finding_items:
        sev = (f.get("severity") or "info").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

    # 综合评分（取所有项目最新扫描平均分）
    project_scores: dict[str, list[float]] = {}
    for _sid, info in scan_items.items():
        pname = info.get("project_name", info.get("project_id", "unknown"))
        score = info.get("overall_score")
        if score is not None:
            project_scores.setdefault(pname, []).append(float(score))

    avg_scores = {p: sum(scores) / len(scores) for p, scores in project_scores.items()}
    overall_avg = sum(avg_scores.values()) / len(avg_scores) if avg_scores else 0.0

    # 趋势（过去 7 天）
    today = datetime.now()
    trend: list[dict[str, Any]] = []
    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        day_str = day.strftime("%Y-%m-%d")
        day_scans = sum(1 for sid, info in scan_items.items()
                        if info.get("started_at", "").startswith(day_str)
                        or info.get("queued_at", "").startswith(day_str))
        day_findings = sum(1 for f in finding_items
                           if f.get("created_at", "").startswith(day_str))
        trend.append({"date": day_str, "scans": day_scans, "findings": day_findings})

    # TOP 5 高风险项目
    project_risk: list[dict[str, Any]] = []
    for pname, score in sorted(avg_scores.items(), key=lambda x: x[1]):
        level = "critical" if score >= 80 else ("high" if score >= 60 else "medium")
        project_risk.append({"name": pname, "score": round(score, 1), "level": level})
    top_risk = project_risk[:5]

    # 许可证合规率
    license_counts: dict[str, int] = {}
    for a in asset_items:
        lic = a.get("license", "") or a.get("license_spdx_id", "")
        if lic:
            license_counts[lic] = license_counts.get(lic, 0) + 1
    compliance_rate = round(sum(license_counts.values()) / total_assets * 100, 1) if total_assets > 0 else 0.0

    return {
        "kpi": {
            "total_projects": total_projects,
            "total_scans": total_scans,
            "total_assets": total_assets,
            "total_findings": total_findings,
            "overall_avg_score": round(overall_avg, 1),
            "compliance_rate": compliance_rate,
        },
        "severity_distribution": severity_counts,
        "trend": trend,
        "top_risk_projects": top_risk,
        "license_distribution": license_counts,
        "generated_at": datetime.now().isoformat(),
    }


def _empty_dashboard() -> dict[str, Any]:
    """返回空的 Dashboard 数据。"""
    now = datetime.now().isoformat()
    return {
        "kpi": {"total_projects": 0, "total_scans": 0, "total_assets": 0,
                "total_findings": 0, "overall_avg_score": 0.0, "compliance_rate": 0.0},
        "severity_distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "trend": [],
        "top_risk_projects": [],
        "license_distribution": {},
        "generated_at": now,
    }


# ── FastAPI 路由（延迟导入避免测试依赖） ──

try:
    from fastapi import APIRouter, Depends

    from opensca_scanner.service.auth import is_auth_required, require_auth

    router = APIRouter(prefix="/enterprise", tags=["企业Dashboard"])

    _dashboard_cache: dict[str, Any] = {}
    _cache_time: datetime | None = None

    @router.get("/dashboard")
    def get_enterprise_dashboard(
        user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
    ) -> dict[str, Any]:
        """获取企业级 Dashboard 数据。"""
        global _dashboard_cache, _cache_time

        now = datetime.now()
        if _cache_time and (now - _cache_time).seconds < 300 and _dashboard_cache:
            return _dashboard_cache

        data = build_dashboard_data()
        _dashboard_cache = data
        _cache_time = now
        return data

    @router.get("/dashboard/export")
    def export_dashboard_csv(
        user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
    ) -> dict[str, Any]:
        """导出 Dashboard 数据为 CSV。"""
        data = get_enterprise_dashboard()
        lines = ["指标,值"]
        for k, v in data.get("kpi", {}).items():
            lines.append(f"{k},{v}")
        lines.append("")
        lines.append("严重级别,数量")
        for sev, count in data.get("severity_distribution", {}).items():
            lines.append(f"{sev},{count}")
        lines.append("")
        for t in data.get("trend", []):
            lines.append(f"{t['date']},{t['scans']},{t['findings']}")
        lines.append("")
        for p in data.get("top_risk_projects", []):
            lines.append(f"{p['name']},{p['score']},{p['level']}")

        return {
            "csv": "\n".join(lines),
            "filename": f"enterprise_dashboard_{datetime.now().strftime('%Y%m%d')}.csv",
            "generated_at": datetime.now().isoformat(),
        }

except ImportError:
    # 无 FastAPI 环境（测试），仅导出 build_dashboard_data
    router = None
    logger = logging.getLogger(__name__)
    logger.debug("FastAPI 未安装，企业 Dashboard 路由未注册")
