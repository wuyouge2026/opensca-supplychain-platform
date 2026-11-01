#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""第三方 SBOM 导入（G-09）：消费外部 CycloneDX / SPDX 文档转为平台组件清单。

为什么需要：SBOM 生命周期管理不只是"生成"，还要能**消费**——接收供应商交付物
附带的 SBOM、分析第三方软件成分，是 Dependency-Track 类平台的基本能力。

输出统一为平台组件字典：{name, version, purl, license_spdx_id, hashes, ecosystem}，
以及依赖边（CycloneDX dependencies / SPDX relationships）。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_ALGS = {"SHA-256", "SHA-1", "MD5", "SHA-384", "SHA-512", "SHA3-256"}


def detect_sbom_format(doc: dict[str, Any]) -> str:
    """识别 SBOM 格式：cyclonedx | spdx | unknown。"""
    if not isinstance(doc, dict):
        return "unknown"
    if str(doc.get("bomFormat") or "").lower() == "cyclonedx":
        return "cyclonedx"
    if doc.get("spdxVersion") or doc.get("packages") and doc.get("spdxVersion"):
        return "spdx"
    if "spdxVersion" in doc:
        return "spdx"
    return "unknown"


def _eco_from_purl(purl: str) -> str:
    if purl.startswith("pkg:"):
        return purl.split(":", 2)[-1].split("/", 1)[0].lower()
    return ""


def parse_cyclonedx(doc: dict[str, Any]) -> dict[str, Any]:
    """CycloneDX BOM → {components, dependencies}。"""
    components: list[dict[str, Any]] = []
    for c in doc.get("components") or []:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "")
        version = str(c.get("version") or "")
        if not name:
            continue
        purl = str(c.get("purl") or "")
        licenses = []
        for lic in c.get("licenses") or []:
            if isinstance(lic, dict) and isinstance(lic.get("license"), dict):
                licenses.append(str(lic["license"].get("id") or ""))
            elif isinstance(lic, dict) and lic.get("expression"):
                licenses.append(str(lic["expression"]))
        hashes = [
            {"alg": str(h.get("alg") or "").upper(), "content": str(h.get("content") or "")}
            for h in c.get("hashes") or []
            if isinstance(h, dict) and h.get("content") and str(h.get("alg") or "").upper() in _ALGS
        ]
        components.append({
            "name": name,
            "version": version,
            "purl": purl,
            "license_spdx_id": licenses[0] if licenses else "",
            "licenses": licenses,
            "hashes": hashes,
            "ecosystem": _eco_from_purl(purl),
            "source": "cyclonedx-import",
        })
    dependencies = [
        {"ref": str(d.get("ref") or ""), "depends_on": [str(x) for x in d.get("dependsOn") or []]}
        for d in doc.get("dependencies") or []
        if isinstance(d, dict) and d.get("ref")
    ]
    return {"components": components, "dependencies": dependencies}


def parse_spdx(doc: dict[str, Any]) -> dict[str, Any]:
    """SPDX JSON → {components, dependencies}。"""
    components: list[dict[str, Any]] = []
    for p in doc.get("packages") or []:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "")
        version = str(p.get("versionInfo") or "")
        if not name or name.lower() == "documentroot":
            continue
        ext_refs = [
            r for r in p.get("externalRefs") or []
            if isinstance(r, dict) and str(r.get("referenceCategory") or "") == "PACKAGE-MANAGER"
        ]
        purl = str(ext_refs[0].get("referenceLocator") or "") if ext_refs else ""
        licenses = []
        con = str(p.get("licenseConcluded") or "")
        if con and con not in ("NOASSERTION", "NONE"):
            licenses = [x.strip() for x in con.replace("(", "").replace(")", "").split(" OR ")]
        hashes = []
        for cs in p.get("checksums") or []:
            alg = str(cs.get("algorithm") or "").replace("SHA256", "SHA-256").upper()
            if cs.get("checksumValue") and alg in _ALGS:
                hashes.append({"alg": alg, "content": str(cs["checksumValue"])})
        components.append({
            "name": name,
            "version": version,
            "purl": purl,
            "license_spdx_id": licenses[0] if licenses else "",
            "licenses": licenses,
            "hashes": hashes,
            "ecosystem": _eco_from_purl(purl),
            "source": "spdx-import",
        })
    # SPDX 依赖边：relationship type DEPENDS_ON
    dependencies = []
    for r in doc.get("relationships") or []:
        if not isinstance(r, dict):
            continue
        if str(r.get("relationshipType") or "").upper() != "DEPENDS_ON":
            continue
        spdx_of = {
            str(p.get("SPDXID") or p.get("spdxId") or ""): str(p.get("name") or "")
            for p in doc.get("packages") or []
            if isinstance(p, dict)
        }
        ref = spdx_of.get(str(r.get("relatedSpdxElement") or ""), str(r.get("relatedSpdxElement") or ""))
        base = spdx_of.get(str(r.get("spdxElementId") or ""), str(r.get("spdxElementId") or ""))
        dependencies.append({"ref": base, "depends_on": [ref] if ref else []})
    return {"components": components, "dependencies": dependencies}


def import_sbom(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    """导入 SBOM（文件路径 / JSON 字符串 / dict），自动识别格式。

    Raises:
        ValueError: 格式无法识别或 JSON 非法。
    """
    if isinstance(source, dict):
        doc = source
    else:
        p = Path(source)
        raw = p.read_text(encoding="utf-8") if p.exists() else str(source)
        doc = json.loads(raw)
    fmt = detect_sbom_format(doc)
    if fmt == "cyclonedx":
        return parse_cyclonedx(doc)
    if fmt == "spdx":
        return parse_spdx(doc)
    raise ValueError("无法识别的 SBOM 格式（期待 CycloneDX 或 SPDX JSON）")
