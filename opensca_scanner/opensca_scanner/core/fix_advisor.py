#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""精确版本升级建议（G-05）。

为什么需要：成熟 SCA（Snyk/Mend/Dependabot）的修复闭环从"可执行的升级目标"开始，
而不是一句自然语言建议。本模块基于平台既有的版本区间语法（core/version_range.py），
从漏洞受影响区间推导**最小安全升级版本**：

  1. 当前版本不受任何受影响区间覆盖 → 无需升级（如实返回，不造假建议）
  2. 上界无界（[*,x) 之外的全域覆盖）→ 返回 manual（无法从区间推断安全版本）
  3. 否则从当前版本逐 patch 上探，找到第一个不在任何受影响区间的版本（最小改动）

所有建议都会在 reason 中写明推导依据，供前端与 AI 修复草稿引用。
"""
from __future__ import annotations

import logging
import re
from typing import Any

from opensca_scanner.core.version_range import VersionRange

logger = logging.getLogger(__name__)

_MAX_BUMP_STEPS = 500
_VERSION_PART_RE = re.compile(r"^(\d+)(.*)$")


def bump_patch(version: str) -> str | None:
    """把版本号的最后一个纯数字段 +1（2.14.1 → 2.14.2；2.0 → 2.1）。

    返回 None 表示无法安全递增（非数字结尾/无数字段），调用方应回退 manual。
    """
    parts = version.split(".")
    for i in range(len(parts) - 1, -1, -1):
        m = _VERSION_PART_RE.match(parts[i])
        if m and not m.group(2):
            parts[i] = str(int(m.group(1)) + 1)
            return ".".join(parts)
    return None


def same_major(current: str, suggested: str) -> bool:
    a = re.match(r"^(\d+)", current or "")
    b = re.match(r"^(\d+)", suggested or "")
    return bool(a and b) and a.group(1) == b.group(1)


def suggest_upgrade(affected_range: str, current_version: str) -> dict[str, Any]:
    """按漏洞受影响区间给出最小安全升级建议。

    Args:
        affected_range: 平台版本区间表达式（``[2.0.0,2.3.2)||[2.4.0,2.12.3)`` 等）
        current_version: 组件当前版本

    Returns:
        {strategy, current_version, suggested_version, same_major, reason}
        strategy ∈ none | minimal-bump | manual
    """
    result: dict[str, Any] = {
        "strategy": "manual",
        "current_version": current_version,
        "suggested_version": "",
        "same_major": False,
        "reason": "",
    }
    try:
        vr = VersionRange.parse(affected_range or "")
    except ValueError as exc:
        result["reason"] = f"受影响区间无法解析（{exc}），请人工确认升级目标"
        return result

    if not vr.contains(current_version):
        result["strategy"] = "none"
        result["reason"] = f"当前版本 {current_version} 不在受影响区间 {affected_range} 内，无需升级"
        return result

    containing = [iv for iv in vr.intervals if iv.contains(current_version)]
    if any(iv.high == "*" for iv in containing):
        result["reason"] = "受影响区间上界无界，无法从区间推断安全版本；建议升级到官方最新稳定版"
        return result

    # 从「包含当前版本的区间」的最高上界直接起推：
    # 右开 → 上界本身即首个候选；右闭 → 上界的 patch+1。
    # 为什么不从 current 逐 patch 上探：bump 只动最后一段，永远跨不出同主版本（实测教训）。
    from opensca_scanner.core.version_range import compare_versions

    max_iv = containing[0]
    for iv in containing[1:]:
        if compare_versions(iv.high, max_iv.high) > 0:
            max_iv = iv
    ceiling = max_iv.high
    if not max_iv.high_inclusive:
        candidate = ceiling
    else:
        # 右闭：上界本身受影响。取「大于上界的最小版本」——
        # 两段版本（2.0）补第三段（2.0.1）比进位（2.1）更小，才是真正的最小升级
        bumped = bump_patch(ceiling)
        parts = [p for p in ceiling.split(".") if _VERSION_PART_RE.match(p) and not _VERSION_PART_RE.match(p).group(2)]
        candidate = ceiling + ".1" if len(parts) < 3 else bumped
    if candidate is None:
        result["reason"] = f"上界版本 {ceiling} 无法推导后续版本，请人工确认升级目标"
        return result

    steps = 0
    while vr.contains(candidate) and steps < 200:
        steps += 1
        candidate = bump_patch(candidate)
        if candidate is None:
            break

    if candidate is not None and not vr.contains(candidate):
        result["strategy"] = "minimal-bump"
        result["suggested_version"] = candidate
        result["same_major"] = same_major(current_version, candidate)
        result["reason"] = (
            f"受影响区间 {affected_range}；{candidate} 为首个不受影响的版本"
            f"（最小升级，{'同主版本' if result['same_major'] else '跨主版本'}）"
        )
        return result

    result["reason"] = "未能从受影响区间推导出安全版本，请参考官方通告人工确认"
    return result


def suggest_for_component(component_name: str, current_version: str,
                          vulnerabilities: list[dict[str, Any]]) -> dict[str, Any]:
    """为组件的多个漏洞取最严格的升级建议（对所有 CVE 的区间取并集再推导）。

    Args:
        component_name: 组件名（仅用于 reason 可读性）
        current_version: 当前版本
        vulnerabilities: [{affected_version: 区间表达式, cve_id/id: 编号}, ...]
    """
    ranges = [str(v.get("affected_version") or "").strip() for v in vulnerabilities or []]
    ranges = [r for r in ranges if r]
    if not ranges:
        return {"strategy": "manual", "current_version": current_version,
                "suggested_version": "", "same_major": False,
                "reason": "漏洞缺少受影响版本区间，请参考漏洞通告人工确认"}

    # 区间规范化：支持裸比较符与通配（实测：<4.17.21 直接并集会解析错）
    normalized = []
    for r in ranges:
        m = re.match(r"^(<=|>=|<|>)\s*(.+)$", r)
        if m:
            op, ver = m.group(1), m.group(2).strip()
            if op == "<":
                normalized.append(f"(*,{ver})")
            elif op == "<=":
                normalized.append(f"(*,{ver}]")
            elif op == ">":
                normalized.append(f"({ver},*)")
            else:
                normalized.append(f"[{ver},*)")
        elif r == "*":
            normalized.append("*")
        elif r.startswith(("[", "(", "*")):
            normalized.append(r)
        else:
            normalized.append(f"[{r}]")  # 精确版本

    union = "||".join(normalized)
    out = suggest_upgrade(union, current_version)
    cves = [v.get("cve_id") or v.get("id") or "" for v in vulnerabilities or []]
    cves = [c for c in cves if c]
    if cves:
        out["cves"] = cves[:10]
        out["reason"] = f"组件 {component_name} {current_version}：{out['reason']}（涉及 {', '.join(cves[:5])}）"
    return out
