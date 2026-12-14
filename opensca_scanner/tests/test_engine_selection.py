"""per-engine selection（2026-12-14）契约测试。

回归红线：**不传 enabled_engines 时，所有 should_run() 行为与改造前逐字节一致**。
因此这里第一条用例专门钉住"缺省 = 全跑"，其余用例才覆盖勾选与拒绝语义。
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.engine_selection import (
    SELECTABLE_ENGINES,
    InvalidEngineSelectionError,
    validate_enabled_engines,
)
from opensca_scanner.core.engine_stages.base import StageContext
from opensca_scanner.core.engine_stages.external_engines import (
    DastStage,
    DepreachStage,
    OsvscannerStage,
    ProvenanceStage,
    SemgrepStage,
    TrivyStage,
    ZizmorStage,
)
from opensca_scanner.core.engine_stages.inline_stages import CodeCloneStage
from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
from opensca_scanner.service.schemas import ScanRequest

#: 8 个可选引擎对应的 Stage（顺序与 SELECTABLE_ENGINES 一致）
SELECTABLE_STAGES = (
    TrivyStage,
    SemgrepStage,
    DepreachStage,
    OsvscannerStage,
    DastStage,
    ProvenanceStage,
    CodeCloneStage,
    ZizmorStage,
)

#: 让八个 Stage 的"环境具备"条件全部为真的引擎参数
_ALL_ENV_AVAILABLE = {
    "trivy_path": "/usr/local/bin/trivy",
    "semgrep_path": "/usr/local/bin/semgrep",
    "depreach_path": "/usr/local/bin/depreach",
    "osvscanner_path": "/usr/local/bin/osv-scanner",
    "dast_url": "https://target.example.com",
    "enable_provenance_check": True,
    "enable_code_clone": True,
    "enable_cicd_check": True,
}


def _should_run(stage_cls, **engine_kwargs) -> bool:
    ctx = StageContext(engine=ScanEngine(**engine_kwargs), project_path=".")
    return stage_cls(ctx).should_run()


class TestAbsentFieldKeepsExistingBehaviour:
    """缺省字段 = 全部引擎按现有逻辑跑（向后兼容的红线）。"""

    def test_absent_engines_all_selectable_stages_still_run(self):
        for stage_cls in SELECTABLE_STAGES:
            assert _should_run(stage_cls, **_ALL_ENV_AVAILABLE) is True, stage_cls.name

    def test_none_engines_sets_are_identical_to_no_argument(self):
        engine = ScanEngine(**_ALL_ENV_AVAILABLE)
        assert engine.enabled_engines is None
        for name in SELECTABLE_ENGINES:
            assert engine.is_engine_enabled(name) is True

    def test_absent_field_in_public_request_model_is_none(self):
        request = ScanRequest(project_path=".")
        assert request.enabled_engines is None

    def test_absent_field_in_internal_request_model_is_none(self):
        request = ScannerTaskCreateRequest(business_task_id="biz-1", output_prefix="out/1")
        assert request.enabled_engines is None

    def test_missing_env_still_disables_stage_without_selection(self):
        # 缺省不清零既有语义：没有 trivy 路径时 trivy 仍然不跑
        kwargs = dict(_ALL_ENV_AVAILABLE, trivy_path="")
        assert _should_run(TrivyStage, **kwargs) is False


class TestOnlySelectedEngineRuns:
    """只传 ["trivy"]：其余七个引擎的 should_run() 必须为 False。"""

    def test_only_trivy_selected(self):
        kwargs = dict(_ALL_ENV_AVAILABLE, enabled_engines=["trivy"])
        assert _should_run(TrivyStage, **kwargs) is True
        for stage_cls in SELECTABLE_STAGES[1:]:
            assert _should_run(stage_cls, **kwargs) is False, stage_cls.name

    def test_selection_is_not_overridden_by_environment(self):
        # 环境具备 ≠ 本次要跑：勾选是独立的第二个维度
        engine = ScanEngine(**dict(_ALL_ENV_AVAILABLE, enabled_engines=["semgrep"]))
        assert engine.is_engine_enabled("semgrep") is True
        assert engine.is_engine_enabled("trivy") is False
        assert engine.trivy_path  # 环境仍在，只是这次不跑

    def test_engine_names_are_normalised(self):
        engine = ScanEngine(enabled_engines={" trivy ", "trivy", "semgrep"})
        assert engine.enabled_engines == {"trivy", "semgrep"}


class TestRejectedSelections:
    """空数组与未知引擎名拒绝，且文案列出合法值。"""

    def test_empty_list_rejected_by_helper(self):
        with pytest.raises(InvalidEngineSelectionError) as excinfo:
            validate_enabled_engines([])
        message = str(excinfo.value)
        assert "不能为空数组" in message
        assert "trivy" in message

    def test_unknown_name_rejected_with_legal_values(self):
        with pytest.raises(InvalidEngineSelectionError) as excinfo:
            validate_enabled_engines(["trivy", "nope"])
        message = str(excinfo.value)
        assert "nope" in message
        assert all(name in message for name in SELECTABLE_ENGINES)

    def test_public_request_model_rejects_empty_list(self):
        with pytest.raises(ValidationError) as excinfo:
            ScanRequest(project_path=".", enabled_engines=[])
        assert "不能为空数组" in str(excinfo.value)

    def test_public_request_model_rejects_unknown_engine(self):
        with pytest.raises(ValidationError) as excinfo:
            ScanRequest(project_path=".", enabled_engines=["nope"])
        message = str(excinfo.value)
        assert "未知的扫描引擎" in message and "nope" in message
        assert "osvscanner" in message  # 合法值随错误一起返回

    def test_internal_request_model_rejects_unknown_engine(self):
        with pytest.raises(ValidationError) as excinfo:
            ScannerTaskCreateRequest(
                business_task_id="biz-1",
                output_prefix="out/1",
                enabled_engines=["guarddog"],
            )
        # guarddog 只在 supported_engines 声明、没有 Stage，因此不是可选引擎
        assert "guarddog" in str(excinfo.value)

    def test_engine_construction_rejects_invalid_selection(self):
        with pytest.raises(InvalidEngineSelectionError):
            ScanEngine(enabled_engines=[])

    def test_http_validation_error_maps_to_400_with_readable_detail(self):
        from opensca_scanner.service.fastapi_app import (
            _engine_selection_validation_handler,
        )

        exc = RequestValidationError(
            [
                {
                    "type": "value_error",
                    "loc": ("body", "enabled_engines"),
                    "msg": "Value error, 未知的扫描引擎：nope；可选值：trivy, semgrep",
                    "input": ["nope"],
                }
            ]
        )
        response = asyncio.run(_engine_selection_validation_handler(None, exc))
        assert response.status_code == 400
        body = response.body.decode("utf-8")
        assert "未知的扫描引擎" in body and "trivy" in body
