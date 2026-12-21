"""标准报告渲染内部端点测试（html/json 返回 base64、校验 400、PDF 降级）。

模式与 test_composite_route.py 一致：直调路由函数 + 断言路由依赖（fail-closed），
不起 HTTP 服务。
"""
from __future__ import annotations

import base64
import json

import pytest
from fastapi import HTTPException

from opensca_scanner.core.report.pdf_renderer import PDFRenderer
from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.routers.internal_report_render import (
    PDF_UNAVAILABLE_REASON,
    render_standard_report,
    router,
)

# 最小合法 Report 模型 dict（即 report.json 的内容；其余字段走模型默认值）
REPORT_PAYLOAD = {
    "project_name": "demo-project",
    "scan_time": "2026-12-15T10:00:00",
    "overall_score": 42.0,
    "overall_level": "Medium",
    "total_components": 0,
    "all_findings": [],
    "enhanced_components": [],
}


def test路由必须带内部凭据依赖():
    assert router.prefix == "/internal/reports"
    dependencies = [getattr(dep, "dependency", None) for dep in router.dependencies]
    assert require_internal_token in dependencies


def test_html_json返回base64内容():
    result = render_standard_report(
        {"report": REPORT_PAYLOAD, "formats": ["html", "json"]}
    )

    assert result["failures"] == []
    files = {item["format"]: item for item in result["files"]}
    assert set(files) == {"html", "json"}
    assert files["html"]["filename"] == "report.html"
    assert files["json"]["filename"] == "report.json"

    html = base64.b64decode(files["html"]["contentBase64"]).decode("utf-8")
    assert "demo-project" in html
    parsed = json.loads(base64.b64decode(files["json"]["contentBase64"]).decode("utf-8"))
    assert parsed["project_name"] == "demo-project"


def test_html为自包含单文件_内联本地资源():
    """标准报告走单文件下载：HTML 不能残留 assets/ 外链，否则样式/图表丢失。"""
    result = render_standard_report(
        {"report": REPORT_PAYLOAD, "formats": ["html"]}
    )
    html = base64.b64decode(result["files"][0]["contentBase64"]).decode("utf-8")

    assert 'href="assets/' not in html
    assert 'src="assets/' not in html
    assert "<style>" in html
    assert "echarts" in html.lower()


def test_未知格式返回400并列出可用格式():
    with pytest.raises(HTTPException) as ei:
        render_standard_report({"report": REPORT_PAYLOAD, "formats": ["docx"]})
    assert ei.value.status_code == 400
    assert "docx" in ei.value.detail
    assert "html" in ei.value.detail and "json" in ei.value.detail and "pdf" in ei.value.detail


@pytest.mark.parametrize("formats", [[], None, "html"])
def test_formats为空或非数组返回400(formats):
    with pytest.raises(HTTPException) as ei:
        render_standard_report({"report": REPORT_PAYLOAD, "formats": formats})
    assert ei.value.status_code == 400
    assert "formats" in ei.value.detail


def test_缺少report返回400():
    with pytest.raises(HTTPException) as ei:
        render_standard_report({"formats": ["html"]})
    assert ei.value.status_code == 400
    assert "report" in ei.value.detail


def test_report无法解析返回400():
    with pytest.raises(HTTPException) as ei:
        render_standard_report({"report": {"project_name": "x"}, "formats": ["json"]})
    assert ei.value.status_code == 400
    assert "report" in ei.value.detail


def test_pdf不可用进入failures且其它格式照常成功(monkeypatch):
    # 强制判定 Playwright 不可用，测试不依赖运行环境是否真的装了 Playwright
    monkeypatch.setattr(
        PDFRenderer, "_check_playwright", lambda self: setattr(self, "_available", False)
    )

    result = render_standard_report(
        {"report": REPORT_PAYLOAD, "formats": ["html", "pdf"]}
    )

    assert [item["format"] for item in result["files"]] == ["html"]
    assert result["failures"] == [
        {"format": "pdf", "reason": PDF_UNAVAILABLE_REASON}
    ]


def test_仅PDF不可用返回空files与可读failures(monkeypatch):
    monkeypatch.setattr(
        PDFRenderer, "_check_playwright", lambda self: setattr(self, "_available", False)
    )

    result = render_standard_report({"report": REPORT_PAYLOAD, "formats": ["pdf"]})

    assert result["files"] == []
    assert len(result["failures"]) == 1
    assert result["failures"][0]["format"] == "pdf"
    assert "Playwright" in result["failures"][0]["reason"]

# ── 2026-12-21：兼容 JSONRenderer 形态（Spring 标准报告再生成路径） ──

RENDERER_REPORT_PAYLOAD = {
    "schemaVersion": "1.0",
    "project_name": "demo-project",
    "scan_time": "2026-12-15T10:00:00",
    "engine": {"name": "OpenSCA Scanner", "version": "1.0.0"},
    "summary": {
        "total_components": 1,
        "vulnerable_components": 1,
        "total_findings": 1,
        "overall_score": 42.0,
        "overall_level": "Medium",
        "dimension_scores": {"vulnerability_density": 40.0},
    },
    "dimension_scores": {"vulnerability_density": 40.0, "exploit_difficulty": 45.0},
    "risk_level_distribution": {"medium": 1},
    "findings": [
        {
            "schemaVersion": 1,
            "rule_id": "CVE-2024-0001",
            "rule_name": "Trivy: log4j-core",
            "category": "vulnerability",
            "severity": "high",
            "description": "[Trivy] RCE - log4j-core@2.14.1",
            "recommendation": "升级 log4j-core 2.14.1 至 2.17.0",
            "extra_data": {"source": "trivy"},
            "component_name": "log4j-core",
            "component_version": "2.14.1",
            "status": "open",
        }
    ],
    "components": [
        {
            "name": "log4j-core",
            "vendor": "",
            "version": "2.14.1",
            "language": "java",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "license_name": "",
            "license_spdx_id": "",
            "paths": [],
            "risk_score": 70.0,
            "risk_level": "High",
            "suggested_fix": {},
            "matched_vulnerabilities": [],
            "findings": [
                {
                    "schemaVersion": 1,
                    "rule_id": "CVE-2024-0001",
                    "rule_name": "Trivy: log4j-core",
                    "category": "vulnerability",
                    "severity": "high",
                    "description": "[Trivy] RCE - log4j-core@2.14.1",
                    "recommendation": "升级 log4j-core 2.14.1 至 2.17.0",
                    "extra_data": {"source": "trivy"},
                    "component_name": "log4j-core",
                    "component_version": "2.14.1",
                    "status": "open",
                }
            ],
        }
    ],
    "sbom": [
        {
            "name": "log4j-core",
            "vendor": "",
            "version": "2.14.1",
            "license_name": "",
            "license_spdx_id": "",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "paths": [],
        }
    ],
    "detector_status": {},
}


def test_兼容JSONRenderer形态_report_json也能渲染出组件与发现():
    """Spring ReportGenerationService 发送的是 report.json（JSONRenderer 形态）。

    修复前 Report(**raw) 会忽略 components/findings，渲染出空白报告；现在必须完整还原。
    """
    result = render_standard_report(
        {"report": RENDERER_REPORT_PAYLOAD, "formats": ["html", "json"]}
    )
    assert result["failures"] == []
    files = {item["format"]: item for item in result["files"]}
    html = base64.b64decode(files["html"]["contentBase64"]).decode("utf-8")
    assert "demo-project" in html
    assert "log4j-core" in html
    assert "CVE-2024-0001" in html

    rendered = json.loads(base64.b64decode(files["json"]["contentBase64"]).decode("utf-8"))
    assert rendered["project_name"] == "demo-project"
    assert rendered["summary"]["total_components"] == 1
    assert rendered["summary"]["total_findings"] == 1
    assert rendered["summary"]["overall_score"] == 42.0
    assert [c["name"] for c in rendered["components"]] == ["log4j-core"]
    assert rendered["findings"][0]["rule_id"] == "CVE-2024-0001"
    assert [s["name"] for s in rendered["sbom"]] == ["log4j-core"]


def test_形态判定_缺少必要字段仍返回400():
    with pytest.raises(HTTPException) as ei:
        render_standard_report({"report": {"project_name": "x"}, "formats": ["json"]})
    assert ei.value.status_code == 400
