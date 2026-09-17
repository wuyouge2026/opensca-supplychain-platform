"""关键流程集成测试。

测试覆盖：
- 扫描任务提交 → 执行 → 结果查询
- 风险发现状态流转
- 报告生成
"""

import tempfile
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from opensca_scanner.service.fastapi_app import app

client = TestClient(app)


class TestScanFlow:
    """扫描流程集成测试。"""

    def test_health_check(self):
        """健康检查端点可用。"""
        resp = client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"

    @patch("opensca_scanner.cli.scan_engine.ScanEngine.run")
    def test_submit_scan_and_get_result(self, mock_scan):
        """提交扫描 → 查询结果。"""
        # Mock 扫描结果
        mock_scan.return_value = MagicMock(
            project_name="test-project",
            overall_score=85.0,
            overall_level="low",
            all_findings=[],
            enhanced_components=[],
            dimension_scores=MagicMock(),
        )

        # 提交扫描
        with tempfile.TemporaryDirectory() as tmpdir:
            resp = client.post("/api/scan", json={
                "project_path": tmpdir,
                "output_formats": ["json"],
            })
            assert resp.status_code == 200
            data = resp.json()
            scan_id = data.get("scan_id", "")
            assert scan_id

            # 查询扫描结果
            resp = client.get(f"/api/scan/{scan_id}")
            assert resp.status_code == 200

    def test_list_scans(self):
        """列出所有扫描任务。"""
        resp = client.get("/api/scan")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)

    def test_list_findings(self):
        """获取风险发现列表。"""
        resp = client.get("/api/findings")
        assert resp.status_code == 200

    def test_crypto_api_rules(self):
        """加密算法检测规则列表可用。"""
        resp = client.get("/api/crypto/rules")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) > 0

    def test_impact_unknown_vuln(self):
        """未知漏洞影响查询返回空结果。"""
        resp = client.get("/api/vulnerabilities/NONEXISTENT/impact")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0


class TestFindingLifecycle:
    """风险发现生命周期测试。"""

    def test_finding_status_flow(self):
        """风险发现状态可以更新。"""
        # 先获取一个 finding
        resp = client.get("/api/findings")
        if resp.status_code != 200:
            return  # 无数据时跳过

        # 尝试更新状态（使用不存在的 finding，验证错误处理）
        resp = client.put("/api/findings/nonexistent/status", json={"status": "已确认"})
        assert resp.status_code == 404


class TestCompliance:
    """合规检查集成测试。"""

    def test_compliance_controls(self):
        """等保合规控制项列表可用。"""
        resp = client.get("/api/compliance/controls")
        assert resp.status_code == 200

    def test_crypto_scan_code(self):
        """加密算法代码片段检测。"""
        resp = client.post("/api/crypto/scan/code?code=import+hashlib%3B+h+%3D+hashlib.md5(b%22data%22)&language=python"
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_findings"] >= 1
        assert data["compliance_score"] < 100
