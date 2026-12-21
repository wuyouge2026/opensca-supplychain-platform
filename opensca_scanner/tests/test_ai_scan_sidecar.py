"""opensca-ai sidecar：扫描期 AI 端点（AI 恶意包检测 / 版本区间抽取）单元测试。"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import HTTPException

from opensca_scanner.service import ai_sidecar_app
from opensca_scanner.service.routers.internal_ai_scan import (
    MaliciousScanRequest,
    VersionRangeItem,
    VersionRangeRequest,
    extract_version_ranges,
    scan_malicious,
)


def test_ai_scan_routes_registered():
    paths = set(ai_sidecar_app.app.openapi()["paths"])
    assert "/api/internal/ai/malicious" in paths
    assert "/api/internal/ai/version-ranges" in paths


def test_malicious_model_path_必须在允许目录内(monkeypatch, tmp_path: Path):
    roots = tmp_path / "models"
    roots.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setenv("OPENSCA_AI_MODEL_ROOTS", str(roots))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(HTTPException) as exc:
        scan_malicious(MaliciousScanRequest(components=[], model_path=str(outside)))
    assert exc.value.status_code == 400
    assert "ai_model_path" in exc.value.detail


def test_malicious_模型缺失返回unavailable状态(monkeypatch, tmp_path: Path):
    roots = tmp_path / "models"
    roots.mkdir()
    monkeypatch.setenv("OPENSCA_AI_MODEL_ROOTS", str(roots))
    monkeypatch.chdir(tmp_path)
    out = scan_malicious(
        MaliciousScanRequest(
            components=[{"name": "left-pad", "version": "1.3.0", "vendor": "", "language": "JavaScript"}],
            model_path=str(roots / "missing-model"),
            threshold=0.8,
        )
    )
    assert out["findings"] == []
    status = out["detector_status"]
    assert status["rule_id"] == "AI_MALICIOUS"
    assert status["state"] == "unavailable"
    assert status["reason"]
    assert status["hits"] == 0


def test_version_ranges_正则提取(monkeypatch):
    out = extract_version_ranges(
        VersionRangeRequest(
            items=[
                VersionRangeItem(description="lodash versions prior to 4.17.21 are vulnerable to command injection."),
                VersionRangeItem(description="A flaw exists in the library without version numbers."),
                VersionRangeItem(description=""),
            ],
            enable_llm=False,
        )
    )
    results = out["results"]
    assert len(results) == 3
    assert results[0]["source"] == "regex"
    assert "4.17.21" in results[0]["affected_version"]
    assert results[1]["affected_version"] == "" and results[1]["source"] == "none"
    assert results[2]["affected_version"] == "" and results[2]["source"] == "none"


def test_version_ranges_低置信度回落LLM(monkeypatch, tmp_path: Path):
    calls: list[str] = []

    class FakeLLMExtractor:
        def __init__(self, api_key="", api_endpoint="", model="", cache_path="", max_retries=2):
            assert api_key == "sk-test"
            assert api_endpoint == "https://llm.example.invalid/v1"
            assert cache_path.endswith("llm_cache.sqlite")

        def extract(self, description: str):
            calls.append(description)
            if "unparseable" in description:
                return {"affected_ranges": [], "fixed_versions": [], "source": "llm", "error": "LLM 出口未放行"}
            return {
                "affected_ranges": [{"start": "1.0", "end": "1.2"}],
                "fixed_versions": ["1.2.1"],
                "source": "llm",
            }

        def close(self):
            pass

    import opensca_scanner.core.nlp.llm_extractor as llm_extractor_mod

    monkeypatch.setattr(llm_extractor_mod, "LLMExtractor", FakeLLMExtractor)
    out = extract_version_ranges(
        VersionRangeRequest(
            items=[
                VersionRangeItem(description="A flaw exists in the library."),
                VersionRangeItem(description="unparseable description"),
                VersionRangeItem(description="versions 1.0.0 through 2.0.0 are affected"),
            ],
            enable_llm=True,
            llm_api_key="sk-test",
            llm_endpoint="https://llm.example.invalid/v1",
        )
    )
    results = out["results"]
    assert results[0]["source"] == "llm" and results[0]["affected_version"] == "1.0 - 1.2"
    assert results[1]["source"] == "none" and results[1]["affected_version"] == ""
    assert "LLM 出口未放行" in results[1].get("error", "")
    assert results[2]["source"] == "regex"  # 正则已命中，不调 LLM
    assert len(calls) == 2
