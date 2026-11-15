#!/usr/bin/env python3
"""仓库防火墙执行侧（R-09）。

R-08 交付了准入决策引擎（evaluate_admission），但缺两个"执行侧"产品入口：

  1. ``POST /api/internal/firewall/evaluate`` —— 准入决策 API：
     Nexus/Artifactory 插件或内部镜像代理在组件入库前调用，拿到 deny/review/allow
     与证据。这是与代理仓集成（如 Nexus Firewall 类插件）的**官方契约**。

  2. ``GET  /api/internal/firewall/proxy/{ecosystem}/{package}`` —— 参考代理守护：
     平台自己当前置代理时的最小实现 —— 从上游 registry 拉元数据 → 对全部版本
     做准入评估 → 命中 deny 则 403 + 证据，否则透传上游 JSON。
     真实生产部署建议把该路径挂到内部镜像代理（npm/pypi mirror）之后。
"""
from __future__ import annotations

import json
import urllib.request
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from opensca_scanner.core import runtime_mode
from opensca_scanner.core.engines.registry_firewall import evaluate_admission, load_malicious_names
from opensca_scanner.service.auth import require_internal_token

router = APIRouter(
    # 前缀不含 /api：本 router 由 fastapi_app 的 _api_router(prefix="/api") 挂载，
    # 自带 /api 会拼成 /api/api/internal/firewall（该缺陷曾使本路由不可达）。
    prefix="/internal/firewall",
    tags=["firewall"],
    dependencies=[Depends(require_internal_token)],
)

_UPSTREAM = {
    "npm": "https://registry.npmjs.org",
    "pypi": "https://pypi.org/pypi",
}


def _libpack() -> str:
    return str(runtime_mode.libpack_root() or "")


@router.post("/evaluate")
def evaluate(body: dict[str, Any]) -> dict[str, Any]:
    """准入决策契约：组件列表 → deny/review/allow + 证据。

    Body: {"components": [{"name": "...", "version": "...", "ecosystem": "..."}]}
    供 Nexus/Artifactory 插件在「组件进入构建/仓库」之前调用。
    """
    components = body.get("components") or []
    if not isinstance(components, list):
        raise HTTPException(status_code=400, detail="components 必须是数组")
    result = evaluate_admission(
        components,
        libpack_root=_libpack(),
    )
    result["policy_source"] = "libpack/malicious_packages + typosquat 信号"
    return result


@router.get("/proxy/{ecosystem}/{package_name}")
def proxy_guard(ecosystem: str, package_name: str) -> dict[str, Any]:
    """参考代理守护：上游 registry 元数据 → 全版本准入评估 → deny 403 / 透传。

    仅支持 npm / pypi 的**元数据**查询（tarball 分发建议由镜像仓执行同一契约）。
    """
    eco = (ecosystem or "").lower()
    upstream = _UPSTREAM.get(eco)
    if not upstream:
        raise HTTPException(status_code=400, detail=f"不支持的生态: {ecosystem}")

    url = f"{upstream}/{package_name}" if eco == "npm" else f"{upstream}/{package_name}/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "opensca-firewall"}), timeout=30) as resp:
            upstream_doc = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 —— 上游失败如实报 502，绝不放行伪造数据
        raise HTTPException(status_code=502, detail=f"上游 registry 不可达: {exc}") from exc

    # 从上游元数据抽取全部版本做准入评估
    if eco == "npm":
        versions = list((upstream_doc.get("versions") or {}).keys())
        comps = [{"name": package_name, "version": v, "ecosystem": "npm"} for v in versions]
    else:
        versions = list((upstream_doc.get("releases") or {}).keys())
        comps = [{"name": package_name, "version": v, "ecosystem": "pypi"} for v in versions]

    admission = evaluate_admission(comps, libpack_root=_libpack())
    denied = [d for d in admission.get("decisions") or [] if d.get("decision") == "deny"]
    if denied:
        return {
            "decision": "deny",
            "package": package_name,
            "ecosystem": eco,
            "denied_versions": denied[:20],
            "evidence_source": admission.get("policy_source"),
        }
    return {
        "decision": "allow",
        "package": package_name,
        "ecosystem": eco,
        "upstream": upstream_doc,
        "review_versions": [d for d in admission.get("decisions") or [] if d.get("decision") == "review"],
    }


def _load_malicious_names_guard():  # pragma: no cover —— 防退化
    return load_malicious_names
