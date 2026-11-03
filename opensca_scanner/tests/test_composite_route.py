# -*- coding: utf-8 -*-
"""综合报告内部端点测试：docx 产出、400 语义、降级渲染、fail-closed 鉴权依赖。

对应计划任务 6。模式与 test_internal_checklist_router.py 一致：直调路由函数 +
断言路由依赖（fail-closed），不起 HTTP 服务。
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

import pytest
from fastapi import HTTPException

_sys.path.insert(0, str(_Path(__file__).resolve().parent))   # 同目录测试模块互 import

from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.routers.internal_composite import composite_report, router

# ── 测试素材 ──────────────────────────────────────────────────

TECH = {
    "overall_score": 67.0,
    "overall_label": "高风险",
    "severity_counts": {"critical": 1, "high": 3, "medium": 8, "low": 2, "none": 142},
    "radar": {"malicious": 95, "vulnerability": 70, "source_risk": 48,
              "version_policy": 42, "license": 0, "deprecated": 35},
    "total_components": 156,
    "components": [{"name": "event-stream", "version": "3.3.4", "license": "MIT",
                    "risk_score": 95.0, "severity_cn": "极危", "findings_count": 1}],
    "recommendations": [{"priority": "P0", "component": "event-stream@3.3.4",
                         "issue": "恶意包", "suggestion": "立即移除"}],
    "findings": [
        {"rule_id": "VULN_001", "rule_name": "已知漏洞", "category": "vulnerability",
         "severity": "high", "description": "CVE-2023-1234", "component_name": "axios@0.18.0"},
        {"rule_id": "SECRET_001", "rule_name": "凭据泄漏", "category": "secret",
         "severity": "high", "description": "hardcoded key", "component_name": "src/config.py"},
    ],
}

ITEM_ROWS = [
    {"itemNo": "A1-1", "section": "安全管理", "l1": "供应链安全制度", "content": "条款 A1-1",
     "module": "A1", "isKey": True, "manualVerdict": "符合"},
    {"itemNo": "C2-1", "section": "技术防护", "l1": "使用第三方组件安全情况", "content": "条款 C2-1",
     "module": "C2", "manualVerdict": "不符合"},
]

FACTS = {
    "components_total": 156, "components_with_vulns": 12,
    "findings_by_severity": {"critical": 1, "high": 3},
}

PARAMS = {"no": "SSR-2026-001", "class": "受控"}

TECH_NEEDED_FINDINGS = [
    {"rule_id": "VULN_001", "rule_name": "已知漏洞", "category": "vulnerability",
     "severity": "critical", "description": "CVE-2023-1234", "component_name": "axios@0.18.0"},
    {"rule_id": "MALICIOUS_001", "rule_name": "恶意包", "category": "malicious",
     "severity": "critical", "description": "已知投毒包", "component_name": "event-stream@3.3.4"},
]


def _payload(**overrides) -> dict:
    payload = {"technical": TECH, "items": ITEM_ROWS, "facts": FACTS,
               "params": PARAMS, "blocks": _blocks()}
    payload.update(overrides)
    return payload


def _blocks() -> dict:
    """服务侧装配的检测表章节（与 test_checklist_renderer.make_blocks 同构的最小集）。"""
    from test_checklist_renderer import make_blocks
    return make_blocks()


# ── fail-closed ───────────────────────────────────────────────

def test路由必须带内部凭据依赖():
    """fail-closed：路由必须带 require_internal_token 依赖（与 internal_checklist 同规则）。"""
    assert router.prefix == "/internal/report"
    dependencies = [getattr(dep, "dependency", None) for dep in router.dependencies]
    assert require_internal_token in dependencies


# ── 正常渲染 ──────────────────────────────────────────────────

def test_composite_render_returns_docx():
    """合法负载 → docx 字节 + 校验告警响应头。"""
    resp = composite_report(_payload())
    assert resp.status_code == 200
    assert resp.media_type == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    assert resp.body[:2] == b"PK"
    assert "X-Report-Validation-Warnings" in resp.headers


def test_findings_row_input_builds_technical_summary():
    """spring 只传 findings 原始行 → Python 侧重构 technical 摘要（CON-1）。"""
    payload = _payload(technical=None, findings=TECH_NEEDED_FINDINGS)
    resp = composite_report(payload)
    assert resp.status_code == 200
    assert resp.body[:2] == b"PK"


def test_composite_render_without_checklist_degrades():
    """无 items（检测表未开展）→ 仍产出 docx（AC-006 降级），综合判定基于技术分。"""
    resp = composite_report(_payload(items=[], facts={}))
    assert resp.status_code == 200
    assert resp.body[:2] == b"PK"


# ── 400 语义（脏输入不 500）───────────────────────────────────

def test_缺technical且缺items返回400():
    with pytest.raises(HTTPException) as ei:
        composite_report({"params": PARAMS})
    assert ei.value.status_code == 400
    assert "technical" in ei.value.detail


def test_technical_label非法返回400():
    bad = dict(TECH, overall_label="不确定")
    with pytest.raises(HTTPException) as ei:
        composite_report(_payload(technical=bad))
    assert ei.value.status_code == 400
    assert "overall_label" in ei.value.detail


def test_strict缺块返回400():
    payload = _payload()
    payload["blocks"] = {k: v for k, v in _blocks().items() if k != "standards"}
    with pytest.raises(HTTPException) as ei:
        composite_report(payload)
    assert ei.value.status_code == 400
    assert "standards" in ei.value.detail


def test_strict为假时允许草稿产出():
    payload = _payload()
    payload["blocks"] = {k: v for k, v in _blocks().items() if k != "standards"}
    payload["strict"] = False
    resp = composite_report(payload)
    assert resp.status_code == 200

