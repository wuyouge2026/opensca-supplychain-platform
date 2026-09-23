"""FastAPI 服务测试。"""

import queue
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from opensca_scanner.service import fastapi_app
from opensca_scanner.service.db import FileStorage
from opensca_scanner.service.schemas import ScanRequest

app = fastapi_app.app


def _reset_scan_queue_state() -> None:
    while True:
        try:
            fastapi_app._scan_queue.get_nowait()
            fastapi_app._scan_queue.task_done()
        except queue.Empty:
            break
    fastapi_app._queued_scan_ids.clear()
    fastapi_app._queue_restored = False


class TestServiceHealth:
    """测试服务健康检查。"""

    def setup_method(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        fastapi_app._storage = FileStorage(
            str(Path(self._tmpdir.name) / "scan_results.json")
        )
        self.storage = fastapi_app._storage
        _reset_scan_queue_state()
        self.client = TestClient(app)

    def teardown_method(self):
        self._tmpdir.cleanup()

    def test_health_endpoint(self):
        """健康检查返回 ok。"""
        response = self.client.get("/api/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert "version" in data

    def test_scan_submit_and_query(self):
        """提交扫描并查询结果。"""
        # 提交扫描
        response = self.client.post("/api/scan",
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

        result = self.client.get(f"/api/scan/{scan_id}")
        assert result.status_code == 200
        result_data = result.json()
        assert result_data["scan_id"] == scan_id
        # 状态可能是 pending（队列中）、running 或 completed
        assert result_data["status"] in ("pending", "running", "completed", "failed")

    def test_scan_not_found(self):
        """不存在的 scan_id 返回 404。"""
        response = self.client.get("/api/scan/nonexistent123")
        assert response.status_code == 404

    def test_list_scans(self):
        """列出所有扫描任务。"""
        response = self.client.get("/api/scan")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    def test_scan_request_accepts_web_and_engine_fields(self):
        """Web 端和外部引擎参数应被后端 Schema 接收。"""
        req = ScanRequest(
            project_path="./test_project",
            formats=["json", "html"],
            tenant_id="tenant_a",
            workspace_id="workspace_a",
            project_name="demo",
            customer_name="customer",
            trivy_path="/usr/bin/trivy",
            semgrep_path="/usr/bin/semgrep",
            depreach_path="/opt/depreach",
            report_template="evaluation",
            enable_llm=True,
            llm_api_key="sk-test",
            dast_url="http://127.0.0.1",
            dast_path="/usr/bin/nuclei",
            enable_container_check=True,
            enable_iast=True,
            iast_report_path="./iast.json",
            enable_fuzzing=True,
            fuzzing_corpus_path="./corpus",
            enable_secret_scan=True,
            enable_provenance_check=True,
            enable_cicd_check=True,
            zizmor_path="/usr/local/bin/zizmor",
        )
        assert req.project_name == "demo"
        assert req.tenant_id == "tenant_a"
        assert req.trivy_path.endswith("trivy")
        assert req.report_template == "evaluation"
        assert req.enable_container_check is True
        assert req.enable_secret_scan is True
        # CI/CD 工作流安全：开关与二进制路径都要能透传到扫描引擎
        assert req.enable_cicd_check is True
        assert req.zizmor_path.endswith("zizmor")

    def test_finding_status_lifecycle_update(self):
        """风险发现支持状态流转并保留历史。"""
        scan_id = "svc_lifecycle_scan"
        finding_id = f"{scan_id}:1"
        self.storage.set(scan_id, {
            "scan_id": scan_id,
            "status": "completed",
            "project_name": "svc-project",
            "project_path": "./svc-project",
        })
        self.storage.set_findings(scan_id, [{
            "id": finding_id,
            "scan_id": scan_id,
            "cveId": "CVE-TEST-0001",
            "title": "测试风险",
            "severity": "高危",
            "severity_raw": "high",
            "component": "pkg-a",
            "project": "svc-project",
            "status": "待确认",
            "type": "CVE",
        }])

        response = self.client.put(f"/api/findings/{finding_id}/status",
            json={"status": "整改中", "comment": "已派发整改"},
        )
        assert response.status_code == 200
        data = response.json()["finding"]
        assert data["status"] == "整改中"
        assert data["status_history"][-1]["comment"] == "已派发整改"

    def test_assets_and_findings_use_persisted_data_first(self):
        """资产和风险列表优先返回归档数据，避免只展示 Mock。"""
        scan_id = "svc_assets_scan"
        self.storage.set(scan_id, {
            "scan_id": scan_id,
            "status": "completed",
            "project_name": "asset-project",
            "project_path": "./asset-project",
        })
        self.storage.upsert_assets(scan_id, [{
            "id": f"{scan_id}:asset:1",
            "name": "pkg-real",
            "version": "1.0.0",
            "ecosystem": "Python",
            "project": "asset-project",
            "projects": 1,
            "vulns": 1,
            "critical": 1,
            "score": 90,
            "license": "MIT",
        }])
        self.storage.set_findings(scan_id, [{
            "id": f"{scan_id}:1",
            "scan_id": scan_id,
            "cveId": "CVE-REAL-0001",
            "title": "真实归档风险",
            "severity": "极危",
            "severity_raw": "critical",
            "component": "pkg-real",
            "project": "asset-project",
            "status": "待确认",
            "type": "CVE",
        }])

        assets = self.client.get("/api/assets").json()
        findings = self.client.get("/api/findings").json()
        assert any(a["name"] == "pkg-real" for a in assets)
        assert any(f["cveId"] == "CVE-REAL-0001" for f in findings)

    def test_project_crud_and_scan_aggregation(self):
        """项目档案和扫描聚合应合并展示。"""
        response = self.client.post("/api/projects",
            json={
                "project_id": "proj_delivery_1",
                "project_name": "交付项目A",
                "customer_name": "客户A",
                "owner": "auditor",
                "tags": ["P1", "试点"],
                "description": "供应链安全评估项目",
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["project_id"] == "proj_delivery_1"

        self.storage.set("svc_project_scan", {
            "scan_id": "svc_project_scan",
            "project_id": "proj_delivery_1",
            "project_name": "交付项目A",
            "customer_name": "客户A",
            "owner": "auditor",
            "tags": ["P1", "试点"],
            "status": "completed",
            "project_path": "./delivery-a",
            "overall_score": 88,
            "overall_level": "low",
            "total_components": 2,
            "total_findings": 1,
            "completed_at": "2026-06-14T10:00:00",
        })

        projects = self.client.get("/api/projects").json()
        target = next(p for p in projects if p["project_id"] == "proj_delivery_1")
        assert target["total_scans"] >= 1
        assert target["latest_score"] == 88

    def test_supplier_asset_and_sbom_upload(self):
        """供应商、资产和 SBOM 上传应形成可检索归档。"""
        supplier = self.client.post("/api/suppliers",
            json={
                "supplier_id": "sup_acme",
                "name": "ACME Software",
                "qualification_status": "已审核",
                "risk_level": "medium",
                "components": ["pkg-supplier"],
            },
        )
        assert supplier.status_code == 200
        assert supplier.json()["supplier"]["supplier_id"] == "sup_acme"

        asset = self.client.post("/api/assets",
            json={
                "id": "asset_supplier_pkg",
                "name": "pkg-supplier",
                "version": "2.0.0",
                "ecosystem": "npm",
                "project": "交付项目A",
                "supplier_id": "sup_acme",
                "license": "MIT",
                "score": 35,
            },
        )
        assert asset.status_code == 200
        assets = self.client.get("/api/assets?supplier_id=sup_acme").json()
        assert any(a["name"] == "pkg-supplier" for a in assets)

        sbom = self.client.post("/api/sbom",
            json={
                "project_name": "交付项目A",
                "project_id": "proj_delivery_1",
                "format": "cyclonedx",
                "version": "1.5",
                "sbom_data": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {
                            "name": "pkg-supplier",
                            "version": "2.0.0",
                            "purl": "pkg:npm/pkg-supplier@2.0.0",
                            "licenses": [{"license": {"id": "MIT"}}],
                        }
                    ],
                    "dependencies": [{"ref": "pkg:npm/pkg-supplier@2.0.0"}],
                },
            },
        )
        assert sbom.status_code == 200
        sbom_list = self.client.get("/api/sbom?project=交付项目A").json()
        assert any(item["components"] == 1 for item in sbom_list)

    def test_finding_review_and_bulk_status_update(self):
        """人工复核和批量状态更新应保留状态历史。"""
        scan_id = "svc_review_scan"
        finding_ids = [f"{scan_id}:1", f"{scan_id}:2"]
        self.storage.set(scan_id, {
            "scan_id": scan_id,
            "status": "completed",
            "project_name": "review-project",
            "project_path": "./review-project",
        })
        self.storage.set_findings(scan_id, [
            {
                "id": finding_ids[0],
                "scan_id": scan_id,
                "cveId": "CVE-REVIEW-0001",
                "title": "需复核风险1",
                "severity": "高危",
                "severity_raw": "high",
                "component": "pkg-review",
                "project": "review-project",
                "status": "待确认",
                "type": "CVE",
            },
            {
                "id": finding_ids[1],
                "scan_id": scan_id,
                "cveId": "CVE-REVIEW-0002",
                "title": "需复核风险2",
                "severity": "中危",
                "severity_raw": "medium",
                "component": "pkg-review",
                "project": "review-project",
                "status": "待确认",
                "type": "CVE",
            },
        ])

        review = self.client.post(f"/api/findings/{finding_ids[0]}/review",
            json={
                "reviewer": "auditor",
                "decision": "false_positive",
                "comment": "人工确认误报",
            },
        )
        assert review.status_code == 200
        reviewed = review.json()["finding"]
        assert reviewed["status"] == "误报"
        assert reviewed["reviews"][-1]["reviewer"] == "auditor"

        bulk = self.client.put("/api/findings/status",
            json={
                "finding_ids": finding_ids,
                "status": "整改中",
                "comment": "统一进入整改",
            },
        )
        assert bulk.status_code == 200
        assert len(bulk.json()["updated"]) == 2

    def test_cancelled_scan_is_not_run_by_worker(self):
        """已取消的排队任务被 worker 取到时应跳过执行。"""
        import uuid

        from opensca_scanner.service.fastapi_app import _scan_queue, _scan_worker_loop

        scan_id = f"cancel_{uuid.uuid4().hex[:8]}"
        self.storage.set(scan_id, {
            "scan_id": scan_id,
            "status": "cancelled",
            "project_name": "cancel-project",
            "project_path": "./cancel-project",
        })
        _scan_queue.put((scan_id, ScanRequest(project_path="./cancel-project")))

        import threading
        worker = threading.Thread(target=_scan_worker_loop, daemon=True)
        worker.start()
        _scan_queue.join()

        result = self.storage.get(scan_id)
        assert result["status"] == "cancelled"

    def test_pending_scan_is_restored_from_persistent_storage(self, monkeypatch):
        """服务重启后，持久化的待执行任务应恢复到队列继续执行。"""
        scan_id = "restore_pending_scan"
        self.storage.set(scan_id, {
            "scan_id": scan_id,
            "status": "running",
            "tenant_id": "tenant_restore",
            "workspace_id": "ws_restore",
            "project_id": "proj_restore",
            "project_name": "恢复项目",
            "project_path": "./restore-project",
            "request_data": {
                "project_path": "./restore-project",
                "formats": ["json"],
                "tenant_id": "tenant_restore",
                "workspace_id": "ws_restore",
                "project_id": "proj_restore",
                "project_name": "恢复项目",
            },
        })
        executed = []

        def fake_run_scan(scan_id_arg, req):
            executed.append((scan_id_arg, req.project_path, req.project_id))
            self.storage.update(scan_id_arg, {
                "status": "completed",
                "completed_at": "2026-06-14T10:00:00",
            })

        monkeypatch.setattr(fastapi_app, "_run_scan_task", fake_run_scan)
        restored = fastapi_app._restore_pending_scans()
        assert restored == 1
        fastapi_app._ensure_worker()
        fastapi_app._scan_queue.join()

        assert executed == [(scan_id, "./restore-project", "proj_restore")]
        assert self.storage.get(scan_id)["status"] == "completed"

    def test_tenant_workspace_project_scope_and_membership(self):
        """租户/工作区/项目成员作用域应贯穿项目、资产、风险。"""
        tenant = self.client.post("/api/tenants",
            json={"tenant_id": "tenant_scope", "name": "租户A"},
        )
        assert tenant.status_code == 200
        workspace = self.client.post("/api/workspaces",
            json={
                "workspace_id": "ws_scope",
                "tenant_id": "tenant_scope",
                "name": "工作区A",
            },
        )
        assert workspace.status_code == 200
        project = self.client.post("/api/projects",
            json={
                "tenant_id": "tenant_scope",
                "workspace_id": "ws_scope",
                "project_id": "proj_scope",
                "project_name": "隔离项目",
            },
        )
        assert project.status_code == 200
        member = self.client.post("/api/projects/proj_scope/members",
            json={"username": "auditor", "role": "viewer", "permissions": ["finding:read"]},
        )
        assert member.status_code == 200

        self.storage.set("scan_scope", {
            "scan_id": "scan_scope",
            "tenant_id": "tenant_scope",
            "workspace_id": "ws_scope",
            "project_id": "proj_scope",
            "project_name": "隔离项目",
            "status": "completed",
            "project_path": "./scope",
        })
        self.storage.set_findings("scan_scope", [{
            "id": "scan_scope:1",
            "scan_id": "scan_scope",
            "tenant_id": "tenant_scope",
            "workspace_id": "ws_scope",
            "project_id": "proj_scope",
            "project": "隔离项目",
            "cveId": "CVE-SCOPE-0001",
            "title": "隔离风险",
            "severity": "高危",
            "status": "待确认",
            "component": "pkg-scope",
            "type": "CVE",
        }])
        findings = self.client.get("/api/findings?project=隔离项目").json()
        assert any(f["cveId"] == "CVE-SCOPE-0001" for f in findings)

    def test_sbom_compare_evidence_export_and_retest(self):
        """SBOM 对比、证据包导出和风险复测应形成交付闭环。"""
        self.client.post("/api/projects",
            json={
                "tenant_id": "tenant_delivery",
                "workspace_id": "ws_delivery",
                "project_id": "proj_delivery",
                "project_name": "交付闭环项目",
            },
        )
        base = self.client.post("/api/sbom",
            json={
                "tenant_id": "tenant_delivery",
                "workspace_id": "ws_delivery",
                "project_id": "proj_delivery",
                "project_name": "交付闭环项目",
                "sbom_data": {
                    "components": [
                        {"name": "pkg-a", "version": "1.0.0", "purl": "pkg:npm/pkg-a@1.0.0", "licenses": [{"license": {"id": "MIT"}}]},
                        {"name": "pkg-b", "version": "1.0.0", "purl": "pkg:npm/pkg-b@1.0.0"},
                    ]
                },
            },
        ).json()["sbom"]
        target = self.client.post("/api/sbom",
            json={
                "tenant_id": "tenant_delivery",
                "workspace_id": "ws_delivery",
                "project_id": "proj_delivery",
                "project_name": "交付闭环项目",
                "sbom_data": {
                    "components": [
                        {"name": "pkg-a", "version": "1.1.0", "purl": "pkg:npm/pkg-a@1.1.0", "licenses": [{"license": {"id": "Apache-2.0"}}]},
                        {"name": "pkg-c", "version": "1.0.0", "purl": "pkg:npm/pkg-c@1.0.0"},
                    ]
                },
            },
        ).json()["sbom"]
        compare = self.client.get(f"/api/sbom/compare?base={base['id']}&target={target['id']}")
        assert compare.status_code == 200
        assert compare.json()["counts"]["added"] >= 1
        assert compare.json()["counts"]["removed"] >= 1

        self.storage.set("scan_delivery", {
            "scan_id": "scan_delivery",
            "tenant_id": "tenant_delivery",
            "workspace_id": "ws_delivery",
            "project_id": "proj_delivery",
            "project_name": "交付闭环项目",
            "status": "completed",
            "project_path": "./delivery",
        })
        self.storage.set_findings("scan_delivery", [{
            "id": "scan_delivery:1",
            "scan_id": "scan_delivery",
            "tenant_id": "tenant_delivery",
            "workspace_id": "ws_delivery",
            "project_id": "proj_delivery",
            "project": "交付闭环项目",
            "cveId": "CVE-RETEST-0001",
            "title": "复测风险",
            "severity": "中危",
            "status": "整改中",
            "component": "pkg-a",
            "type": "CVE",
        }])
        retest = self.client.post("/api/findings/scan_delivery:1/retest",
            json={"tester": "qa", "result": "passed", "comment": "复测通过"},
        )
        assert retest.status_code == 200
        finding = retest.json()["finding"]
        assert finding["status"] == "已复测"
        assert finding["retests"][-1]["tester"] == "qa"

        export = self.client.get("/api/projects/proj_delivery/evidence/export")
        assert export.status_code == 200
        assert export.headers["content-type"] == "application/zip"

    def test_sensitive_endpoints_require_auth_when_enabled(self, monkeypatch):
        """认证开启后，补充管理接口必须拒绝匿名访问。"""
        monkeypatch.setattr(fastapi_app, "_ENABLE_MOCK_DATA", False)
        monkeypatch.setattr(
            fastapi_app,
            "is_auth_required",
            lambda: True,
        )

        assert self.client.post("/api/auth/refresh").status_code == 401
        assert self.client.get("/api/users").status_code == 401
        assert self.client.put("/api/system/config", json={"logLevel": "DEBUG"}).status_code == 401
        assert self.client.get("/api/system/config").status_code == 401

    def test_finding_shortcuts_update_persisted_status(self):
        """接受风险/误报快捷接口应复用真实状态流转并写回存储。"""
        scan_id = "svc_shortcut_scan"
        finding_id = f"{scan_id}:1"
        self.storage.set(scan_id, {
            "scan_id": scan_id,
            "status": "completed",
            "project_name": "shortcut-project",
            "project_path": "./shortcut-project",
        })
        self.storage.set_findings(scan_id, [{
            "id": finding_id,
            "scan_id": scan_id,
            "cveId": "CVE-SHORT-0001",
            "title": "快捷操作风险",
            "severity": "中危",
            "component": "pkg-short",
            "project": "shortcut-project",
            "status": "待确认",
            "type": "CVE",
        }])

        accepted = self.client.post(f"/api/findings/{finding_id}/accept")
        assert accepted.status_code == 200
        assert accepted.json()["finding"]["status"] == "接受风险"

        false_positive = self.client.post(f"/api/findings/{finding_id}/false-positive")
        assert false_positive.status_code == 200
        updated = false_positive.json()["finding"]
        assert updated["status"] == "误报"
        assert updated["status_history"][-1]["comment"] == "快捷操作：标记误报"

    def test_policy_and_system_config_are_persisted(self):
        """策略配置和系统配置应写入存储，避免服务重启后丢失。"""
        login = self.client.post("/api/auth/login",
            # 加固后 admin123 这类弱默认口令已被禁止；使用 conftest 提供的测试用户
            json={"username": "admin", "password": "pytest-admin-Passw0rd"},
        )
        assert login.status_code == 200
        headers = {"Authorization": f"Bearer {login.json()['token']}"}

        system = self.client.put("/api/system/config",
            json={"scanTimeout": 900},
            headers=headers,
        )
        assert system.status_code == 200
        assert self.storage.get_config("system_config")["value"]["scanTimeout"] == 900

        weights = self.client.put("/api/policy/weights",
            json={"vulnerability_density": 50, "malicious_risk": 50},
            headers=headers,
        )
        assert weights.status_code == 200
        saved_policy = self.storage.get_config("scoring_policy")["value"]
        assert "weights" in saved_policy
        assert sum(saved_policy["weights"].values()) in {99, 100, 101}
