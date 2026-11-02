# -*- coding: utf-8 -*-
"""客户整体报告端点测试：docx 产出、降级、400 语义、fail-closed 鉴权依赖。"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

import pytest
from fastapi import HTTPException

_sys.path.insert(0, str(_Path(__file__).resolve().parent))

from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.routers.internal_customer import customer_report, router

CUSTOMER = {"name": "某航空公司", "code": "CUST-1", "industry": "民航",
            "contact": "张工", "description": ""}

SOFTWARES = [
    {"projectId": 61, "name": "订座系统", "findings": [
        {"rule_id": "VULN_001", "rule_name": "已知漏洞", "category": "vulnerability",
         "severity": "critical", "description": "CVE", "component_name": "axios@0.18.0"}]},
    {"projectId": 62, "name": "官网门户", "findings": []},
]

ITEM_ROWS = [
    {"itemNo": "A1-1", "section": "安全管理", "l1": "供应链安全制度", "content": "条款 A1-1",
     "module": "A1", "isKey": True, "manualVerdict": "符合"},
]

PARAMS = {"no": "CSR-2026-001", "class": "受控"}


def _payload(**overrides) -> dict:
    from test_checklist_renderer import make_blocks
    payload = {"customer": CUSTOMER, "softwares": SOFTWARES, "items": ITEM_ROWS,
               "facts": {"components_total": 300}, "params": PARAMS, "blocks": make_blocks()}
    payload.update(overrides)
    return payload


def test路由必须带内部凭据依赖():
    assert router.prefix == "/internal/report"
    dependencies = [getattr(dep, "dependency", None) for dep in router.dependencies]
    assert require_internal_token in dependencies


def test_customer_render_returns_docx():
    """合法负载 → docx 字节（PK 头）+ 告警响应头。"""
    resp = customer_report(_payload())
    assert resp.status_code == 200
    assert resp.body[:2] == b"PK"
    assert "X-Report-Validation-Warnings" in resp.headers


def test_customer_render_without_assessment_degrades():
    """无管理评估（items 缺省）→ 降级渲染（INV-3）。"""
    payload = _payload(items=[], facts={})
    resp = customer_report(payload)
    assert resp.status_code == 200 and resp.body[:2] == b"PK"


def test缺customer或softwares返回400():
    with pytest.raises(HTTPException) as ei:
        customer_report({"items": [], "params": {}})
    assert ei.value.status_code == 400
    assert "customer" in ei.value.detail


def test_strict缺块返回400():
    payload = _payload()
    payload["blocks"] = {k: v for k, v in payload["blocks"].items() if k != "standards"}
    with pytest.raises(HTTPException) as ei:
        customer_report(payload)
    assert ei.value.status_code == 400
    assert "standards" in ei.value.detail

