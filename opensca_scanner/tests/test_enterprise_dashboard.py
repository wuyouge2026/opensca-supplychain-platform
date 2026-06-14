"""企业 Dashboard 聚合逻辑测试。"""

from datetime import datetime

from opensca_scanner.service.routers.enterprise import build_dashboard_data


class TestEnterpriseDashboard:
    """企业 Dashboard 聚合逻辑测试。"""

    def test_build_dashboard_structure(self):
        """验证 Dashboard 数据结构完整性。"""
        data = build_dashboard_data()
        assert "kpi" in data
        assert "severity_distribution" in data
        assert "trend" in data
        assert "top_risk_projects" in data
        assert "license_distribution" in data
        assert "generated_at" in data

    def test_kpi_fields(self):
        """验证 KPI 字段完整性。"""
        data = build_dashboard_data()
        kpi = data["kpi"]
        for field in ["total_projects", "total_scans", "total_assets",
                       "total_findings", "overall_avg_score", "compliance_rate"]:
            assert field in kpi
            assert isinstance(kpi[field], (int, float))

    def test_severity_distribution(self):
        """验证风险分布包含所有级别。"""
        data = build_dashboard_data()
        dist = data["severity_distribution"]
        for sev in ["critical", "high", "medium", "low", "info"]:
            assert sev in dist
            assert isinstance(dist[sev], int)

    def test_trend_structure(self):
        """验证趋势数据结构。"""
        data = build_dashboard_data()
        trend = data["trend"]
        assert isinstance(trend, list)
        for entry in trend:
            assert "date" in entry
            assert "scans" in entry
            assert "findings" in entry

    def test_top_risk_projects(self):
        """验证 TOP 风险项目列表结构。"""
        data = build_dashboard_data()
        top = data["top_risk_projects"]
        assert isinstance(top, list)
        for p in top:
            assert "name" in p
            assert "score" in p
            assert "level" in p

    def test_generated_at(self):
        """验证生成时间戳。"""
        data = build_dashboard_data()
        assert "generated_at" in data
        datetime.fromisoformat(data["generated_at"])
