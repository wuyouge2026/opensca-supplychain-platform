"""复测有效性门禁（P0-3）扫描侧契约。

背景：复测收口过去只看“新扫描里还有没有这条 finding”，不看产出基线 finding
的引擎这次到底跑没跑。引擎跳过时 finding 消失，会被误判为“已修复”。
因此扫描摘要（回调到 Spring 的 scan_task.summary_json）必须带
``engine_coverage``：每个阶段是否真的运行、产出多少、没运行的原因。

本文件钉住四件事：
1. 运行成功的阶段 ran=true 且 findings>=1（secret 引擎真实命中）；
2. 引擎被启用但 CLI 不可用/跳过时 ran=false 且带原因（不是静默 ran=true）；
3. ScanEngine 报告对象带上 coverage；
4. 上传制品与仓库扫描两条输入路径的 summary 都带 coverage，回调载荷原样转发。
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.engine_stages import build_default_stages, run_stages
from opensca_scanner.core.engine_stages.base import StageContext
from opensca_scanner.core.scoring.calculator import ScoreCalculator
from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
from opensca_scanner.service.scanner_runtime import ScannerRuntime

SECRET_LINE = 'API_KEY="abcdefghijklmnopqrstuvwxyz123456"\n'
COVERAGE_KEYS = {"stage", "ran", "findings", "error"}


def test_run_stages_reports_ran_and_skipped_stages(tmp_path):
    (tmp_path / ".env").write_text(SECRET_LINE, encoding="utf-8")
    engine = ScanEngine(
        mock=True,
        enable_secret_scan=True,
        # 路径非空 → should_run=True；但 CLI 不存在 → scan 必须如实报告“没跑”
        trivy_path=str(tmp_path / "no-such-trivy"),
    )
    ctx = StageContext(
        engine=engine, project_path=str(tmp_path), calculator=ScoreCalculator()
    )

    coverage = run_stages(build_default_stages(ctx))
    by_stage = {item["stage"]: item for item in coverage}

    assert all(set(item) >= COVERAGE_KEYS for item in coverage)
    assert by_stage["secret"]["ran"] is True
    assert by_stage["secret"]["findings"] >= 1
    assert by_stage["trivy"]["ran"] is False
    assert by_stage["trivy"]["error"], "被跳过的引擎必须给出可读原因"


def test_scan_report_carries_engine_coverage(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text(SECRET_LINE, encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()

    engine = ScanEngine(
        mock=True,
        enable_secret_scan=True,
        trivy_path=str(tmp_path / "no-such-trivy"),
    )
    report = engine.run(str(project), ["json"], str(out))

    coverage = {item["stage"]: item for item in report.engine_coverage}
    assert coverage["secret"]["ran"] is True
    assert coverage["secret"]["findings"] >= 1
    assert coverage["trivy"]["ran"] is False
    assert coverage["trivy"]["error"]


def _fake_report(engine_coverage):
    return SimpleNamespace(
        overall_score=1.0,
        overall_level="low",
        total_components=0,
        all_findings=[],
        engine_coverage=engine_coverage,
    )


@pytest.mark.parametrize(
    "input_kwargs",
    [
        {"input_object_key": "in/x.json"},
        {"repo_url": "https://gitlab.example.com/g/p.git"},
    ],
    ids=["upload", "repo"],
)
def test_run_task_summary_includes_engine_coverage(tmp_path, monkeypatch, input_kwargs):
    runtime = ScannerRuntime.__new__(ScannerRuntime)  # 跳过 __init__ 的外部依赖
    runtime.artifact_store = MagicMock()
    req = ScannerTaskCreateRequest(
        business_task_id="b-1", output_prefix="results/b-1", **input_kwargs
    )
    coverage = [
        {"stage": "secret", "ran": True, "findings": 2, "error": ""},
        {"stage": "trivy", "ran": False, "findings": 0, "error": "Trivy CLI 不可用"},
    ]

    class _FakeEngine:
        def run(self, project_path, formats, output_dir, progress_callback=None):
            return _fake_report(coverage)

    monkeypatch.setattr(runtime, "_resolve_project_input", lambda req, work_dir: tmp_path)
    monkeypatch.setattr(runtime, "_build_engine", lambda req, out: _FakeEngine())
    with patch("opensca_scanner.service.scanner_runtime.JSONRenderer") as renderer_cls:
        renderer_cls.return_value.render_to_dict.return_value = {"overall_score": 1}
        result = runtime.run_task(req)

    assert result.summary["engine_coverage"] == coverage


def test_callback_payload_forwards_engine_coverage(monkeypatch):
    from opensca_scanner.service.routers import scanner as scanner_router

    captured: dict = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

    class FakeClient:
        def __init__(self, timeout):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return None

        def post(self, url, json, **kwargs):
            captured["url"] = url
            captured["payload"] = json
            captured["headers"] = kwargs.get("headers", {})
            return FakeResponse()

    monkeypatch.setattr("httpx.Client", FakeClient)
    req = ScannerTaskCreateRequest(
        business_task_id="b-1",
        output_prefix="results/b-1",
        input_object_key="in/x.json",
        callback_url="http://spring-api:8080/api/internal/scanner/callback",
    )
    coverage = [{"stage": "secret", "ran": True, "findings": 1, "error": ""}]
    scanner_router._notify_callback(
        req,
        "scanner-1",
        {
            "status": "completed",
            "progress": 100,
            "stage_message": "扫描完成",
            "summary": {"engine_coverage": coverage},
            "result_object_key": "",
            "report_object_keys": [],
            "error": "",
        },
    )

    assert captured["payload"]["summary"]["engine_coverage"] == coverage
