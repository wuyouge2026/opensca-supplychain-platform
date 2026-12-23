from __future__ import annotations

import base64

import pytest
from fastapi import HTTPException

from opensca_scanner.service.routers.internal_report_render import render_standard_report


def _report_payload():
    return {
        "project_name": "demo-project",
        "scan_time": "2026-12-15T10:00:00",
        "overall_score": 42.0,
        "overall_level": "Medium",
        "total_components": 0,
        "all_findings": [],
        "enhanced_components": [],
    }


def test_report_template_evaluation_uses_evaluation_html_template():
    result = render_standard_report(
        {"report": _report_payload(), "formats": ["html"], "report_template": "evaluation"}
    )
    html = base64.b64decode(result["files"][0]["contentBase64"]).decode("utf-8")
    assert 'id="reachability"' in html


def test_report_template_unknown_returns_400():
    with pytest.raises(HTTPException) as ei:
        render_standard_report(
            {"report": _report_payload(), "formats": ["html"], "report_template": "unknown"}
        )
    assert ei.value.status_code == 400
    assert "report_template" in ei.value.detail
