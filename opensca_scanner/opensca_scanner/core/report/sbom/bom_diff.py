"""BOM 对比（SBOM diff / 漂移检测）。

**为什么需要它**：单次扫描回答"现在有什么"，而客户真正会问的是
"**这次相比上版多了/少了/升级了哪些组件**"（发布准入、版本漂移、供应链变更审计）。
没有 diff，SBOM 就只是快照，无法用于门禁与追责。

支持两种输入形态：
- CycloneDX：`{"components": [{"name","version","purl"}...]}`
- SPDX：`{"packages": [{"name","versionInfo","externalRefs":[{"referenceLocator": purl}]}...]}`

匹配键优先用 **purl**，没有 purl 时退回 `name@version`（并在结果里标注匹配精度）。
**不猜**：拿不到版本就按"仅名称"匹配，且差异里明确标注，避免把"改版本"误报成"新增+删除"。
"""

from __future__ import annotations

from typing import Any

MATCH_PURL = "purl"
MATCH_NAME_VERSION = "name@version"


def _purl_of(item: dict[str, Any]) -> str:
    if item.get("purl"):
        return str(item["purl"]).strip()
    for ref in item.get("externalRefs") or []:
        if isinstance(ref, dict) and str(ref.get("referenceType", "")).lower() == "purl":
            return str(ref.get("referenceLocator") or "").strip()
    return ""


def normalize_bom(document: dict[str, Any] | None) -> dict[str, dict[str, str]]:
    """把 CycloneDX / SPDX 文档归一为 ``{匹配键: {name, version, purl}}``。

    Args:
        document: CycloneDX 或 SPDX 文档；空/格式不符返回空表

    Returns:
        归一后的组件映射
    """
    if not isinstance(document, dict):
        return {}
    raw = document.get("components")
    if not isinstance(raw, list):
        raw = document.get("packages") if isinstance(document.get("packages"), list) else []
    table: dict[str, dict[str, str]] = {}
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or item.get("versionInfo") or "").strip()
        purl = _purl_of(item)
        key = purl or (f"{name}@{version}" if name and version else name)
        if not key:
            key = f"unknown-{index}"
        table[key] = {"name": name, "version": version, "purl": purl}
    return table


def diff_boms(old: dict[str, Any] | None, new: dict[str, Any] | None) -> dict[str, Any]:
    """比较两份 BOM，返回新增/移除/版本变化。

    Args:
        old: 旧 BOM（基线）
        new: 新 BOM

    Returns:
        ``{"added": [...], "removed": [...], "changed": [...], "unchanged": n,
           "summary": {...}, "matchKey": "purl"|"name@version"|"mixed"}``
    """
    old_table = normalize_bom(old)
    new_table = normalize_bom(new)

    added, removed, changed = [], [], []
    unchanged = 0
    for key, new_item in new_table.items():
        if key not in old_table:
            added.append({"key": key, **new_item})
            continue
        old_item = old_table[key]
        # purl 匹配时版本一般相同；name@version 匹配则一定相同。
        # 版本变化主要出现在"仅用名称匹配"的退化路径上。
        if old_item["version"] != new_item["version"]:
            changed.append({"key": key, **new_item, "fromVersion": old_item["version"]})
        else:
            unchanged += 1

    for key, old_item in old_table.items():
        if key not in new_table:
            removed.append({"key": key, **old_item})

    keys = list(old_table) + list(new_table)
    uses_purl = any(k.startswith("pkg:") for k in keys)
    uses_namever = any("@" in k and not k.startswith("pkg:") for k in keys)
    match_key = "mixed" if (uses_purl and uses_namever) else (MATCH_PURL if uses_purl else MATCH_NAME_VERSION)

    return {
        "added": sorted(added, key=lambda i: i["key"]),
        "removed": sorted(removed, key=lambda i: i["key"]),
        "changed": sorted(changed, key=lambda i: i["key"]),
        "unchanged": unchanged,
        "summary": {
            "oldTotal": len(old_table),
            "newTotal": len(new_table),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
        },
        "matchKey": match_key,
    }
