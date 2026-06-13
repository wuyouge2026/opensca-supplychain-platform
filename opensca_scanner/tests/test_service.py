"""FastAPI 服务测试。"""

import pytest
from fastapi.testclient import TestClient

from opensca_scanner.service.fastapi_app import app


class TestServiceHealth:
    """测试服务健康检查。"""

    def setup_method(self):
        self.client = TestClient(app)

    def test_health_endpoint(self):
        """健康检查返回 ok。"""
        response = self.client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert "version" in data

    def test_scan_submit_and_query(self):
        """提交扫描并查询结果。"""
        # 提交扫描
        response = self.client.post(
            "/scan",
            json={
                "project_path": "./test_project",
                "formats": ["json"],
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert "scan_id" in data
        assert data["status"] == "accepted"
        scan_id = data["scan_id"]

        # 查询结果（可能需要等待后台线程完成）
        import time
        time.sleep(0.5)

        result = self.client.get(f"/scan/{scan_id}")
        assert result.status_code == 200
        result_data = result.json()
        assert result_data["scan_id"] == scan_id
        # 状态可能是 running 或 completed
        assert result_data["status"] in ("running", "completed", "failed")

    def test_scan_not_found(self):
        """不存在的 scan_id 返回 404。"""
        response = self.client.get("/scan/nonexistent123")
        assert response.status_code == 404

    def test_list_scans(self):
        """列出所有扫描任务。"""
        response = self.client.get("/scan")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)
