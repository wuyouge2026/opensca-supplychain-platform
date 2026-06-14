"""AI 修复建议生成路由。"""

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from opensca_scanner.core.nlp.fix_suggestion import create_fix_generator
from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ai", tags=["AI 修复建议"])

generator = create_fix_generator()


@router.post("/fix-suggestion")
def generate_fix_suggestion(
    vulnerability_id: str = "",
    vulnerability_name: str = "",
    severity: str = "",
    description: str = "",
    recommendation: str = "",
    component_name: str = "",
    component_version: str = "",
    fixed_version: str = "",
    cwe_id: str = "",
    code_context: str = "",
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> dict[str, Any]:
    """为指定漏洞生成 AI 修复建议。

    使用 LLM 分析漏洞详情并生成修复步骤和代码示例。
    若 LLM 不可用，自动回退到基于规则模板的修复建议。
    """
    result = generator.generate(
        vulnerability_id=vulnerability_id,
        vulnerability_name=vulnerability_name,
        severity=severity,
        description=description,
        recommendation=recommendation,
        component_name=component_name,
        component_version=component_version,
        fixed_version=fixed_version,
        cwe_id=cwe_id,
        code_context=code_context,
    )

    return {
        "vulnerability_id": vulnerability_id,
        "suggestion": result,
    }


@router.post("/fix-suggestion/from-finding")
def generate_fix_from_finding(
    finding_id: str,
    code_context: str = "",
    user: dict[str, Any] | None = Depends(
        require_auth if is_auth_required() else lambda: None
    ),
) -> dict[str, Any]:
    """从已有风险发现生成修复建议。

    自动从存储中获取风险发现的详情，然后调用 AI 生成修复建议。
    """
    from opensca_scanner.service.db import create_storage

    storage = create_storage()
    all_results = storage.list_scan_results()

    finding = _find_finding_by_id(all_results, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"风险发现不存在: {finding_id}")

    result = generator.generate(
        vulnerability_id=finding.get("id", "") or finding.get("cveId", ""),
        vulnerability_name=finding.get("title", ""),
        severity=finding.get("severity_raw", "") or finding.get("severity", ""),
        description=finding.get("description", ""),
        recommendation=finding.get("recommendation", ""),
        component_name=finding.get("component", "") or finding.get("component_name", ""),
        component_version=finding.get("component_version", "") or finding.get("version", ""),
        fixed_version=finding.get("fixedVersion", "") or finding.get("fixed_version", ""),
        cwe_id=(finding.get("extra_data") or {}).get("cwe_id", ""),
        code_context=code_context,
    )

    return {
        "vulnerability_id": finding_id,
        "finding": {
            "title": finding.get("title", ""),
            "severity": finding.get("severity_raw", "") or finding.get("severity", ""),
            "component": finding.get("component", ""),
        },
        "suggestion": result,
    }


def _find_finding_by_id(
    scan_results: list[dict[str, Any]], finding_id: str
) -> dict[str, Any] | None:
    """在扫描结果中按 ID 查找风险发现。"""
    for result in scan_results:
        for f in result.get("findings", []):
            if isinstance(f, dict):
                rid = f.get("id") or f.get("cveId") or f.get("rule_id", "")
                if rid == finding_id:
                    return f
    return None
