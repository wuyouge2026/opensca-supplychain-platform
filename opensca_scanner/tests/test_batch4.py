"""第四批次（R-05/R-08）单元测试：beat 调度、libpack 模块、SBOM/VEX 端点、VEX 接线。"""


import pytest

from opensca_scanner.core.intel.libpack_refresh import run as refresh_run
from opensca_scanner.core.sbom_import import import_sbom
from opensca_scanner.core.vex_consumer import load_vex


class TestBeatSchedule:
    """R-05：知识库刷新任务注册与调度。"""

    def test_refresh_task_registered_and_scheduled(self):
        from opensca_scanner.service import celery_app as ca

        names = ca.celery_app.conf.beat_schedule.keys()
        assert "libpack-refresh-intel-every-6-hours" in names
        assert "libpack-refresh-daily" in names
        # 任务体已注册到 celery
        assert ca.celery_app.tasks["opensca_scanner.service.celery_app.refresh_libpack_task"] is not None

    def test_refresh_task_smoke_missing_sources_partial(self, tmp_path, monkeypatch):
        """网络不可达/源缺失时任务应返回 partial 而非抛异常（beat 不应反复重试炸队列）。"""
        from opensca_scanner.service.celery_app import refresh_libpack_task

        monkeypatch.setenv("OPENSCA_REFRESH_OUT_DIR", str(tmp_path / "libpack-refresh"))
        result = refresh_libpack_task(["kev"])  # 无网/被代理拦截 → FAIL → partial
        assert result["status"] in ("completed", "partial")
        assert "kev" in result["results"]
        assert "out_dir" in result


class TestLibpackModule:
    """脚本薄壳与包模块同源。"""

    def test_run_reports_results_dict(self, tmp_path):
        out = tmp_path / "stage"
        result = refresh_run(out, {"kev"}, None, None, 1000, 10)
        assert isinstance(result, dict) and "kev" in result
        # 无论成败都产出 staging（kev 失败时目录可能存在但无 kev.json）
        assert result["kev"].startswith(("OK", "FAIL"))


class TestSbomVexEndpoints:
    """R-08b：内部端点函数级测试（路由函数直接调用）。"""

    def test_sbom_import_ok(self):
        from opensca_scanner.service.routers.sbom_vex import sbom_import

        doc = {"bomFormat": "CycloneDX", "components": [
            {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}]}
        out = sbom_import(doc)
        assert out["component_count"] == 1
        assert out["components"][0]["ecosystem"] == "npm"

    def test_sbom_import_bad_format_400(self):
        from fastapi import HTTPException

        from opensca_scanner.service.routers.sbom_vex import sbom_import

        with pytest.raises(HTTPException) as ei:
            sbom_import({"nope": 1})
        assert ei.value.status_code == 400

    def test_vex_parse_summary(self):
        from opensca_scanner.service.routers.sbom_vex import vex_parse

        doc = {"bomFormat": "CycloneDX", "vulnerabilities": [
            {"id": "CVE-2021-44228", "analysis": {"state": "not_affected"}}]}
        out = vex_parse(doc)
        assert out["count"] == 1 and out["not_affected"] == 1


class TestVexInScanEngine:
    """R-08a：扫描引擎 VEX 接线（参数存储 + triage 口径）。"""

    def test_engine_accepts_vex_document(self):
        from opensca_scanner.cli.scan_engine import ScanEngine

        engine = ScanEngine(vex_document='{"bomFormat":"CycloneDX","vulnerabilities":[]}')
        assert engine.vex_document != ""

    def test_verdict_excludes_vex_closed_findings(self):
        from opensca_scanner.core.models import Finding
        from opensca_scanner.core.verdict import compute_verdict
        from opensca_scanner.core.vex_consumer import apply_to_findings

        vex = load_vex({"bomFormat": "CycloneDX", "vulnerabilities": [
            {"id": "CVE-2021-44228", "analysis": {"state": "not_affected"}}]})
        f_high = Finding(rule_id="CVE-2021-44228", rule_name="x", category="vulnerability",
                         severity="high", description="")
        f_other = Finding(rule_id="CN_VULN_001", rule_name="y", category="vulnerability",
                          severity="medium", description="")
        apply_to_findings([f_high, f_other], vex)
        # 被 VEX 关闭的 high 不计入
        counts = {"high": 0 if f_high.status == "false_positive" else 1,
                  "medium": 1}
        v = compute_verdict(counts)
        assert v["level"] == "pass"


class TestSbomImportReused:
    def test_spdx_still_imports(self):
        out = import_sbom({"spdxVersion": "SPDX-2.3", "packages": [
            {"name": "log4j-core", "versionInfo": "2.14.1", "SPDXID": "SPDXRef-1"}]})
        assert out["components"][0]["name"] == "log4j-core"
