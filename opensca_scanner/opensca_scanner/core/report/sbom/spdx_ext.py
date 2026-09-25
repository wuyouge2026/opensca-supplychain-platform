"""SPDX 2.3 SBOM 导出。

**为什么需要它**：平台此前只产出 CycloneDX。而客户/监管交付里 SPDX 是另一种主流要求
（例如部分招标与开源合规流程明确要求 SPDX 文档），只给一种格式会在交付环节被卡住。

与 `cyclonedx_ext` 的分工：两者都吃同一份「组件清单 + 依赖边」，
**不重复取数**；差异只在文档结构。因此本模块只做「映射」，不做扫描。

约定与取舍：
- 输出 SPDX 2.3 JSON（`spdxVersion: SPDX-2.3`），`filesAnalyzed: false`——
  我们只做包级成分，不伪造文件级哈希；
- 包标识符用 purl 派生（`SPDXRef-Package-<sanitized purl>`），保证同一组件在多次导出间**稳定可对比**；
- **没有依赖边就不写 `DEPENDS_ON`**：宁缺勿造（与 CycloneDX 侧同一原则）；
- 许可证：`licenseDeclared` 用 SPDX ID；拿不到就写 `NOASSERTION`，不猜。
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

SPDX_VERSION = "SPDX-2.3"
DATA_LICENSE = "CC0-1.0"
_NOASSERTION = "NOASSERTION"
_SAFE_ID = re.compile(r"[^A-Za-z0-9.\-]")


def _spdx_id(seed: str) -> str:
    """把任意字符串转成合法的 SPDXID 片段（SPDX 只允许 [A-Za-z0-9.-]）。"""
    cleaned = _SAFE_ID.sub("-", (seed or "").strip())
    return cleaned.strip("-") or "unknown"


def _package_id(component: Any, index: int) -> str:
    """包标识符：优先由 purl 派生（稳定、可对比），否则退回名称+版本。"""
    purl = getattr(component, "purl", "") or ""
    if purl:
        return f"SPDXRef-Package-{_spdx_id(purl)}"
    seed = f"{getattr(component, 'name', '')}-{getattr(component, 'version', '')}"
    if seed.strip("-"):
        return f"SPDXRef-Package-{_spdx_id(seed)}"
    return f"SPDXRef-Package-unknown-{index}"


def _supplier(component: Any) -> str:
    vendor = (getattr(component, "vendor", "") or "").strip()
    # SPDX 要求 supplier 形如 "Organization: xxx"；没有厂商就 NOASSERTION，不编造
    return f"Organization: {vendor}" if vendor else _NOASSERTION


def _external_refs(component: Any) -> list[dict[str, str]]:
    purl = (getattr(component, "purl", "") or "").strip()
    if not purl:
        return []
    return [
        {
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl,
        }
    ]


def generate_spdx_sbom(
    project_name: str,
    components: list[Any],
    trivy_dependencies: dict[str, Any] | None = None,
    created: str | None = None,
) -> dict[str, Any]:
    """生成 SPDX 2.3 JSON 文档。

    Args:
        project_name: 项目名（进 `name`）
        components: 增强组件列表（元素含 `.component`；也接受裸 `Component`）
        trivy_dependencies: trivy 的 CycloneDX 文档（仅用于取依赖边；可空）
        created: 创建时间（ISO8601）；缺省用当前 UTC

    Returns:
        SPDX 2.3 文档（dict，可直接 json.dump）
    """
    timestamp = created or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    packages: list[dict[str, Any]] = []
    id_by_key: dict[str, str] = {}

    for index, item in enumerate(components):
        component = getattr(item, "component", item)
        spdx_id = _package_id(component, index)
        name = getattr(component, "name", "") or ""
        version = getattr(component, "version", "") or ""
        license_id = (getattr(component, "license_spdx_id", "") or "").strip() or _NOASSERTION

        package: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": name,
            "versionInfo": version or _NOASSERTION,
            "downloadLocation": _NOASSERTION,  # 未解析真实下载地址，不伪造
            "filesAnalyzed": False,
            "licenseConcluded": _NOASSERTION,  # 结论需人工评审，不由工具断言
            "licenseDeclared": license_id,
            "supplier": _supplier(component),
            "externalRefs": _external_refs(component),
        }
        packages.append(package)
        # 依赖边用 purl/名称两种键都登记，提升与 CycloneDX 的 ref 命中率
        purl = (getattr(component, "purl", "") or "").strip()
        if purl:
            id_by_key[purl] = spdx_id
        if name:
            id_by_key[f"{name}@{version}"] = spdx_id
            id_by_key.setdefault(name, spdx_id)

    relationships: list[dict[str, str]] = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": p["SPDXID"]}
        for p in packages
    ]

    # 依赖边：CycloneDX 的 dependencies[].ref 通常等于 bom-ref（trivy 侧多为 purl）
    for edge in ((trivy_dependencies or {}).get("dependencies") or []):
        if not isinstance(edge, dict):
            continue
        src = id_by_key.get(str(edge.get("ref") or "").strip())
        if not src:
            continue
        for target in edge.get("dependsOn") or []:
            dst = id_by_key.get(str(target).strip())
            if dst and dst != src:
                relationships.append(
                    {
                        "spdxElementId": src,
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": dst,
                    }
                )

    namespace_seed = _spdx_id(f"{project_name}-{timestamp}")
    return {
        "spdxVersion": SPDX_VERSION,
        "dataLicense": DATA_LICENSE,
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": project_name or "opensca-sbom",
        "documentNamespace": f"https://opensca.local/spdx/{namespace_seed}",
        "creationInfo": {
            "created": timestamp,
            "creators": ["Tool: opensca-supplychain-platform"],
            "licenseListVersion": "",
        },
        "packages": packages,
        "relationships": relationships,
    }
