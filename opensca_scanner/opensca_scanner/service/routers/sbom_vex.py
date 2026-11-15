#!/usr/bin/env python3
"""SBOM 导入 / VEX 解析内部端点（R-08）。

为什么放内部面：这两个能力是给「平台自身与受信集成方」用的入口（前端页、CI、
供应商门户适配器），不是浏览器直连业务——统一走 /api/internal/** + 内部凭据，
与 scanner/graph 等内部路由同一安全口径。
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from opensca_scanner.core.sbom_import import import_sbom
from opensca_scanner.core.vex_consumer import load_vex
from opensca_scanner.service.auth import require_internal_token

router = APIRouter(
    # 前缀不含 /api（同 firewall.py 说明）：由 _api_router(prefix="/api") 挂载。
    prefix="/internal",
    tags=["sbom-vex"],
    dependencies=[Depends(require_internal_token)],
)


@router.post("/sbom/import")
def sbom_import(doc: dict[str, Any]) -> dict[str, Any]:
    """导入第三方 SBOM（CycloneDX / SPDX JSON），返回平台组件清单与依赖边。"""
    try:
        result = import_sbom(doc)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result["component_count"] = len(result.get("components") or [])
    result["dependency_count"] = len(result.get("dependencies") or [])
    return result


@router.post("/vex/parse")
def vex_parse(doc: dict[str, Any]) -> dict[str, Any]:
    """解析 VEX 文档（CycloneDX-VEX / OpenVEX），返回 {cve: 声明} 索引预览。

    供前端 triage 页与 CI 校验使用；扫描链路的自动应用见
    ``ScannerTaskCreateRequest.vex_document``（G-09/R-08a）。
    """
    try:
        index = load_vex(doc)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "entries": index,
        "count": len(index),
        "not_affected": sum(1 for e in index.values() if e.get("status") == "false_positive"),
        "fixed": sum(1 for e in index.values() if e.get("status") == "closed"),
    }


def _unused_json_guard():  # pragma: no cover —— 防 import 退化（json 供调用方扩展用）
    return json
