#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""许可证冲突矩阵（G-10）。

为什么需要：平台此前只有"单许可证分类 + 策略"，而许可证合规的核心难点是
**组合冲突**（如 GPL-2.0 与 Apache-2.0 不能同项目分发）。GB/T 43848 §6.3 与
Black Duck/Mend 的核心能力都落在这一层。

矩阵维护原则：
  - 只收录**有明确法律共识/权威出处**的冲突对（FSF/GPLv2-FAQ、Apache 基金会
    声明、MPL/EPL FAQ），不做主观推断；
  - 兼容方向有向：compatible[a][b]=True 表示 a 的代码可以并入 b 的衍生作品；
  - SPD X 变体归一：GPL-2.0-only / GPL-2.0-or-later / GPL-2.0 → 家族 GPL-2.0。
"""
from __future__ import annotations

from itertools import combinations
from typing import Any

# ── 家族归一 ────────────────────────────────────────────────

_FAMILY_MAP: dict[str, str] = {
    "GPL-2.0": "GPL-2.0", "GPL-2.0-ONLY": "GPL-2.0", "GPL-2.0-OR-LATER": "GPL-2.0", "GPL-2.0+": "GPL-2.0",
    "GPL-3.0": "GPL-3.0", "GPL-3.0-ONLY": "GPL-3.0", "GPL-3.0-OR-LATER": "GPL-3.0", "GPL-3.0+": "GPL-3.0",
    "LGPL-2.0": "LGPL-2.0", "LGPL-2.1": "LGPL-2.1", "LGPL-3.0": "LGPL-3.0",
    "AGPL-3.0": "AGPL-3.0", "AGPL-3.0-ONLY": "AGPL-3.0", "AGPL-3.0-OR-LATER": "AGPL-3.0",
    "MPL-1.1": "MPL-1.1", "MPL-2.0": "MPL-2.0",
    "CDDL-1.0": "CDDL-1.0", "CDDL-1.1": "CDDL-1.0",
    "EPL-1.0": "EPL-1.0", "EPL-2.0": "EPL-2.0",
    "APACHE-2.0": "Apache-2.0", "APACHE-1.1": "Apache-1.1",
    "MIT": "MIT", "BSD-2-CLAUSE": "BSD", "BSD-3-CLAUSE": "BSD",
    "SSPL-1.0": "SSPL-1.0", "EUPL-1.1": "EUPL-1.2", "EUPL-1.2": "EUPL-1.2",
}


def family(spdx_id: str) -> str:
    """SPDX 变体归一到可比家族（未知 ID 原样大写返回）。"""
    key = (spdx_id or "").strip().upper()
    if key in _FAMILY_MAP:
        return _FAMILY_MAP[key]
    # 常见简写：GPLv2/GPL2 → GPL-2.0
    simplified = (
        key.replace("GPLV3", "GPL-3.0").replace("GPLV2", "GPL-2.0")
        .replace("GPL3", "GPL-3.0").replace("GPL2", "GPL-2.0")
        .replace("AGPLV3", "AGPL-3.0").replace("LGPLV3", "LGPL-3.0").replace("LGPLV2", "LGPL-2.1")
    )
    return simplified


# ── 冲突矩阵（有向：_INCOMPATIBLE[a] = b 能否并入 a 的衍生品）────────
# 语义：_INCOMPATIBLE[a] 中的 b ⇒ 「以 a 为主项目的作品不能引入 b 组件」。

_INCOMPATIBLE: dict[str, set[str]] = {
    "GPL-2.0": {"Apache-2.0"},                     # GPLv2 与 Apache-2.0 不兼容（FSF 明确）
    "GPL-3.0": set(),                              # GPLv3 兼容 Apache-2.0（单向）
    "Apache-2.0": {"GPL-2.0"},                     # Apache-2.0 代码不能并入 GPLv2 作品
    "MPL-2.0": {"GPL-2.0"},                        # MPL-2.0 与 GPLv2-only 不兼容（与 GPLv3 兼容）
    "CDDL-1.0": {"GPL-2.0"},                       # CDDL 与 GPLv2-only 不兼容（二者皆 copyleft 文件级）
    "EPL-2.0": {"GPL-2.0"},
    "EPL-1.0": {"GPL-2.0", "GPL-3.0"},             # EPL-1.0 与 GPL 均不兼容（EPL FAQ）
    "AGPL-3.0": set(),
    "SSPL-1.0": {"Apache-2.0", "MIT", "BSD", "GPL-2.0", "GPL-3.0", "MPL-2.0", "EPL-2.0"},
    "EUPL-1.2": set(),
}

_REASONS: dict[tuple[str, str], str] = {
    ("GPL-2.0", "Apache-2.0"): "FSF 明确 GPLv2 与 Apache-2.0 不兼容（Apache-2.0 条款超出 GPLv2 要求）",
    ("Apache-2.0", "GPL-2.0"): "Apache-2.0 代码并入 GPLv2-only 作品会违反其专利/终止条款",
    ("MPL-2.0", "GPL-2.0"): "MPL-2.0 仅与 GPLv3+/LGPL/AGPL 兼容，不兼容 GPLv2-only",
    ("CDDL-1.0", "GPL-2.0"): "CDDL 与 GPLv2-only 选择冲突（双重许可组合无解）",
    ("EPL-2.0", "GPL-2.0"): "EPL-2.0 仅兼容 GPLv3 及以上",
    ("EPL-1.0", "GPL-2.0"): "EPL-1.0 与 GPLv2 不兼容（EPL FAQ）",
    ("EPL-1.0", "GPL-3.0"): "EPL-1.0 与 GPLv3 不兼容（EPL FAQ）",
    ("SSPL-1.0", "MIT"): "SSPL 附加服务条款，与宽松许可证分发要求冲突（MongoDB 改版争议）",
}


def _reason(a: str, b: str) -> str:
    if (a, b) in _REASONS:
        return _REASONS[(a, b)]
    if (b, a) in _REASONS:
        return _REASONS[(b, a)]
    return f"{a} 与 {b} 的 copyleft/传播条款冲突，组合分发前需法务确认"


def detect_conflicts(licenses: list[str]) -> list[dict[str, Any]]:
    """对项目内全部组件许可证做两两冲突检测。

    Args:
        licenses: 组件 SPDX ID 列表（重复/空值/未知 ID 允许；未知 ID 不参与判定）

    Returns:
        [{a, b, a_family, b_family, severity, reason}]，severity: high（强 copyleft 冲突）/ medium
    """
    fams = sorted({family(x) for x in (licenses or []) if (x or "").strip()})
    strong = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0"}
    out: list[dict[str, Any]] = []
    for a, b in combinations(fams, 2):
        hit_a = b in _INCOMPATIBLE.get(a, set())
        hit_b = a in _INCOMPATIBLE.get(b, set())
        if hit_a or hit_b:
            out.append({
                "a": a,
                "b": b,
                "severity": "high" if (a in strong or b in strong) else "medium",
                "reason": _reason(a, b),
            })
    return out


def evaluate_project_licenses(components: list[dict[str, Any]]) -> dict[str, Any]:
    """项目级许可证冲突评估入口。

    Args:
        components: [{name, version, license_spdx_id}, ...]（EnhancedComponent 子集）

    Returns:
        {conflicts: [...], involved_components: {family: [component_names]}}
    """
    licenses = []
    involved: dict[str, list[str]] = {}
    for c in components or []:
        lic = (c.get("license_spdx_id") or "").strip()
        if not lic:
            continue
        licenses.append(lic)
        involved.setdefault(family(lic), []).append(str(c.get("name") or ""))
    conflicts = detect_conflicts(licenses)
    for c in conflicts:
        c["a_components"] = involved.get(c["a"], [])[:10]
        c["b_components"] = involved.get(c["b"], [])[:10]
    return {"conflicts": conflicts, "involved_components": involved}
