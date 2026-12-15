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

import json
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


# ── P1-4：三个「开启却永远 0 条」的管线规则型引擎必须如实报告覆盖 ──


def _stage_entry(stage_cls, pipeline, *, enhanced_components=None, findings=None):
    ctx = StageContext(
        engine=SimpleNamespace(),
        project_path="/tmp/project",
        pipeline=pipeline,
        enhanced_components=enhanced_components or [],
        all_findings=findings or [],
        calculator=ScoreCalculator(),
    )
    summary = run_stages([stage_cls(ctx)])
    return next(item for item in summary if item["stage"] == stage_cls.name)


def _activity_pipeline(tmp_path, snapshot=None, token=""):
    from opensca_scanner.core.pipeline import Pipeline
    from opensca_scanner.core.rules.activity_score import ActivityScoreRule

    snapshot_path = ""
    if snapshot is not None:
        path = tmp_path / "activity-snapshot.json"
        path.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
        snapshot_path = str(path)
    pipeline = Pipeline()
    pipeline.register_rule(
        ActivityScoreRule(
            github_token=token,
            enable_api=bool(token),
            cache_path=str(tmp_path / "activity-cache.sqlite"),
            snapshot_path=snapshot_path,
        )
    )
    return pipeline


def test_activity_check_without_data_source_is_reported_not_run(tmp_path):
    from opensca_scanner.core.engine_stages.inline_stages import ActivityCheckStage

    entry = _stage_entry(ActivityCheckStage, _activity_pipeline(tmp_path))

    assert entry["ran"] is False
    assert entry["findings"] == 0
    assert entry["error"] == (
        "未配置活动度数据源（缺少 activity-snapshot.json 或 GITHUB_TOKEN）"
    )


def test_activity_check_runs_when_snapshot_is_loaded(tmp_path):
    from opensca_scanner.core.engine_stages.inline_stages import ActivityCheckStage

    snapshot = {
        "dataDate": "2026-12-01",
        "repos": {
            "acme/app": {
                "stars": 1,
                "last_commit_days": 900,
                "open_issues": 1,
                "archived": True,
                "recent_releases_180d": 0,
            }
        },
    }
    entry = _stage_entry(ActivityCheckStage, _activity_pipeline(tmp_path, snapshot=snapshot))

    assert entry["ran"] is True
    assert entry["error"] == ""


def test_activity_check_runs_with_github_token(tmp_path):
    from opensca_scanner.core.engine_stages.inline_stages import ActivityCheckStage

    entry = _stage_entry(
        ActivityCheckStage, _activity_pipeline(tmp_path, token="ghp_test_token")
    )

    assert entry["ran"] is True
    assert entry["error"] == ""


def test_container_check_without_component_dockerfile_is_reported_not_run():
    from opensca_scanner.core.engine_stages.inline_stages import ContainerCheckStage
    from opensca_scanner.core.models import Component, EnhancedComponent
    from opensca_scanner.core.pipeline import Pipeline
    from opensca_scanner.core.rules.container_config import ContainerConfigRule

    pipeline = Pipeline()
    pipeline.register_rule(ContainerConfigRule())
    component = Component(name="app", version="1.0.0", paths=["pom.xml", "src/App.java"])

    entry = _stage_entry(
        ContainerCheckStage,
        pipeline,
        enhanced_components=[EnhancedComponent(component=component)],
    )

    assert entry["ran"] is False
    assert entry["findings"] == 0
    assert entry["error"] == "未发现容器配置文件（Dockerfile 等）"


def test_container_check_runs_when_component_path_has_dockerfile():
    from opensca_scanner.core.engine_stages.inline_stages import ContainerCheckStage
    from opensca_scanner.core.models import Component, EnhancedComponent
    from opensca_scanner.core.pipeline import Pipeline
    from opensca_scanner.core.rules.container_config import ContainerConfigRule

    pipeline = Pipeline()
    pipeline.register_rule(ContainerConfigRule())
    component = Component(name="app", version="1.0.0", paths=["/repo/Dockerfile"])

    entry = _stage_entry(
        ContainerCheckStage,
        pipeline,
        enhanced_components=[EnhancedComponent(component=component)],
    )

    assert entry["ran"] is True
    assert entry["error"] == ""


def test_version_policy_rule_loaded_zero_matches_still_counts_as_ran():
    from opensca_scanner.core.engine_stages.inline_stages import VersionPolicyStage
    from opensca_scanner.core.pipeline import Pipeline
    from opensca_scanner.core.rules.version_policy import VersionPolicyRule

    pipeline = Pipeline()
    pipeline.register_rule(VersionPolicyRule())

    entry = _stage_entry(VersionPolicyStage, pipeline)

    assert entry["ran"] is True
    assert entry["error"] == ""
    assert entry["note"] == "规则已加载，未命中"


def test_version_policy_reports_match_count():
    from opensca_scanner.core.engine_stages.inline_stages import VersionPolicyStage
    from opensca_scanner.core.models import Finding
    from opensca_scanner.core.pipeline import Pipeline
    from opensca_scanner.core.rules.version_policy import VersionPolicyRule

    pipeline = Pipeline()
    pipeline.register_rule(VersionPolicyRule())
    finding = Finding(
        rule_id="VERSION_POLICY_001",
        rule_name="版本策略检测",
        category="version_policy",
        severity="medium",
        description="unpinned",
    )

    entry = _stage_entry(VersionPolicyStage, pipeline, findings=[finding])

    assert entry["ran"] is True
    assert entry["findings"] == 1
    assert "note" not in entry


def test_pipeline_rule_engine_is_reported_disabled_when_rule_absent():
    from opensca_scanner.core.engine_stages.inline_stages import VersionPolicyStage
    from opensca_scanner.core.pipeline import Pipeline

    entry = _stage_entry(VersionPolicyStage, Pipeline())

    assert entry["ran"] is False
    assert entry["error"] == "未启用"


def test_scan_report_marks_unavailable_rule_engines(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(rules_dir))
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text(SECRET_LINE, encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()

    engine = ScanEngine(
        mock=True,
        enable_secret_scan=True,
        enable_activity_check=True,
        enable_container_check=True,
        enable_version_policy=True,
        trivy_path=str(tmp_path / "no-such-trivy"),
    )
    report = engine.run(str(project), ["json"], str(out))

    coverage = {item["stage"]: item for item in report.engine_coverage}
    assert coverage["activityCheck"]["ran"] is False
    assert "activity-snapshot.json" in coverage["activityCheck"]["error"]
    assert coverage["containerCheck"]["ran"] is False
    assert "Dockerfile" in coverage["containerCheck"]["error"]
    assert coverage["versionPolicy"]["ran"] is True
    assert coverage["versionPolicy"]["error"] == ""
