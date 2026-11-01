#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VEX 消费（G-09）：解析供应商/上游 VEX 文档并应用到平台发现。

为什么需要：平台此前只有 VEX **产出**（导出/汇总），不能**消费**上游 VEX ——
供应商声明 "not_affected" 时，平台发现仍会持续告警，等于让用户手工重复triage。
CycloneDX-VEX 与 OpenVEX 两种主流格式都在此解析，状态映射如下：

  not_affected      → false_positive（带 justification 进 extra_data，可审计）
  fixed             → closed（组件已修复）
  affected          → 保持 open（确认受影响）
  under_investigation → 保持 open，extra_data 标注调查中

匹配键：CVE 编号（finding.extra_data.cve_id / rule_id）为主；VEX 侧同时给出
产品标识（purl）时做组件级收窄。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# OpenVEX status → 平台 finding.status
_OPENVEX_MAP = {
    "not_affected": "false_positive",
    "fixed": "closed",
    "affected": "open",
    "under_investigation": "open",
}

# CycloneDX analysis.state → 平台 finding.status


def _cdx_map() -> dict[str, str]:
    return {
        "not_affected": "false_positive",
        "resolved": "closed",
        "resolved_with_pedigree": "closed",
        "exploitable": "open",
        "in_triage": "open",
        "false_positive": "false_positive",
    }


def detect_format(doc: dict[str, Any]) -> str:
    """识别 VEX 文档格式：cyclonedx | openvex | unknown。"""
    if not isinstance(doc, dict):
        return "unknown"
    fmt = str(doc.get("bomFormat") or "").lower()
    if fmt == "cyclonedx" and doc.get("vulnerabilities") is not None:
        return "cyclonedx"
    if "@context" in doc and "statements" in doc:
        return "openvex"
    return "unknown"


def parse_cyclonedx_vex(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """CycloneDX VEX → {cve: {status, justification, detail, products}}。"""
    out: dict[str, dict[str, Any]] = {}
    mapping = _cdx_map()
    for v in doc.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("id") or "").strip().upper()
        if not cve:
            continue
        analysis = v.get("analysis") or {}
        state = str(analysis.get("state") or "").strip().lower()
        products = [
            str((a or {}).get("ref") or "")
            for a in v.get("affects") or []
            if isinstance(a, dict)
        ]
        out[cve] = {
            "status": mapping.get(state, "open"),
            "state": state,
            "justification": str(analysis.get("justification") or ""),
            "detail": str(analysis.get("detail") or ""),
            "products": products,
            "format": "cyclonedx",
        }
    return out


def parse_openvex(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """OpenVEX → {cve: {status, justification, detail, products}}。"""
    out: dict[str, dict[str, Any]] = {}
    for st in doc.get("statements") or []:
        if not isinstance(st, dict):
            continue
        cve = str(((st.get("vulnerability") or {}).get("name")) or "").strip().upper()
        if not cve:
            continue
        status_raw = str(st.get("status") or "").strip().lower()
        products = [
            str((p or {}).get("identifier") or "")
            for p in st.get("products") or []
            if isinstance(p, dict)
        ]
        out[cve] = {
            "status": _OPENVEX_MAP.get(status_raw, "open"),
            "state": status_raw,
            "justification": str(st.get("justification") or ""),
            "detail": str(st.get("status_notes") or ""),
            "products": products,
            "format": "openvex",
        }
    return out


def load_vex(source: str | Path | dict[str, Any]) -> dict[str, dict[str, Any]]:
    """从文件路径/JSON 字符串/dict 加载 VEX 并解析为 {cve: entry}。"""
    if isinstance(source, dict):
        doc = source
    else:
        raw = Path(source).read_text(encoding="utf-8") if Path(source).exists() else str(source)
        doc = json.loads(raw)
    fmt = detect_format(doc)
    if fmt == "cyclonedx":
        return parse_cyclonedx_vex(doc)
    if fmt == "openvex":
        return parse_openvex(doc)
    raise ValueError("无法识别的 VEX 格式（期待 CycloneDX-VEX 或 OpenVEX）")


def apply_to_findings(findings: list[Any], vex_index: dict[str, dict[str, Any]]) -> dict[str, int]:
    """把 VEX 声明应用到平台 finding（就地修改 status/extra_data）。

    Returns:
        {applied, not_affected, fixed} 统计。
    """
    from opensca_scanner.core.scoring.threat_intel import ThreatIntel

    stats = {"applied": 0, "not_affected": 0, "fixed": 0}
    for f in findings or []:
        cve = ThreatIntel.extract_cve(getattr(f, "extra_data", {}) or {}, getattr(f, "rule_id", ""))
        if not cve or cve not in vex_index:
            continue
        entry = vex_index[cve]
        # 产品级收窄：VEX 声明了受影响产品且组件 purl 不在其中 → 不适用
        products = entry.get("products") or []
        comp_purl = str(getattr(f, "extra_data", {}).get("purl") or "")
        if products and comp_purl and comp_purl not in products:
            continue
        status = entry["status"]
        if status == "open":
            # 保持 open，仅标注调查状态
            f.extra_data = {**(f.extra_data or {}), "vex": entry}
            stats["applied"] += 1
            continue
        f.status = status
        f.extra_data = {**(f.extra_data or {}), "vex": entry}
        stats["applied"] += 1
        if status == "false_positive":
            stats["not_affected"] += 1
        elif status == "closed":
            stats["fixed"] += 1
    return stats
