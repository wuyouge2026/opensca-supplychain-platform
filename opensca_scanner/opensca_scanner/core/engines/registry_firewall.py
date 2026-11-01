#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""仓库防火墙 / 组件准入评估（G-08）。

为什么需要：Sonatype Nexus Firewall 的核心价值是「组件**进入构建前**拦截」。
平台此前只能"扫出来给人看"，私有仓库扫描（scan_registries_task）产出新组件后
没有准入判定。本模块把恶意包直配与 typosquat 信号变成**可执行的准入决策**：

  deny   —— 命中恶意库（任意类型）或强 typosquat 信号（编辑距离 ≤1）
  review —— 弱信号（编辑距离 =2 / 未知生态）
  allow  —— 无命中

接线点：celery ``scan_registries_task`` 在 scan_registry 之后调用 evaluate，
blocked 组件随任务结果落审计日志（拦截执行 —— 如代理仓 403 回源 —— 属部署侧
Nexus/Artifactory 插件职责，本模块输出决策与依据）。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from opensca_scanner.core.typosquat import check_name

_DENY = "deny"
_REVIEW = "review"
_ALLOW = "allow"


def load_malicious_names(libpack_root: str) -> dict[str, str]:
    """libpack malicious_packages → {小写包名: 类型}（跨生态扁平索引）。"""
    out: dict[str, str] = {}
    if not libpack_root:
        return out
    path = Path(libpack_root) / "platform" / "malicious_packages.json"
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return out
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        name = (row.get("name") or row.get("product") or "").strip().lower()
        if name:
            out.setdefault(name, str(row.get("type") or "malicious"))
    return out


def evaluate_admission(
    components: list[dict[str, Any]],
    malicious_names: dict[str, str] | None = None,
    libpack_root: str = "",
    max_distance: int = 2,
) -> dict[str, Any]:
    """对新入库组件做准入评估。

    Args:
        components: [{name, version, ecosystem/language?}, ...]
        malicious_names: 恶意包名索引（缺省时从 libpack_root 加载）
        libpack_root: typosquat 信号与恶意库的数据根
        max_distance: 名称相似度阈值

    Returns:
        {
          decisions: [{name, version, decision, rule, evidence}],
          summary: {allow, review, deny}
        }
    """
    index = malicious_names if malicious_names is not None else load_malicious_names(libpack_root)
    decisions: list[dict[str, Any]] = []
    summary = {_ALLOW: 0, _REVIEW: 0, _DENY: 0}
    for comp in components or []:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "").strip()
        version = str(comp.get("version") or "")
        if not name:
            continue
        eco = str(comp.get("ecosystem") or comp.get("language") or "").lower()
        entry: dict[str, Any] = {"name": name, "version": version, "decision": _ALLOW, "rule": "", "evidence": {}}

        # 规则 1：恶意库直配（任意类型）→ deny
        mtype = index.get(name.lower())
        if mtype:
            entry.update({
                "decision": _DENY,
                "rule": f"malicious-db:{mtype}",
                "evidence": {"source": "libpack/malicious_packages", "type": mtype},
            })
            summary[_DENY] += 1
            decisions.append(entry)
            continue

        # 规则 2：typosquat 名称信号（距离 ≤ max_distance）
        hit = check_name(name, eco, libpack_root=libpack_root, max_distance=max_distance)
        if hit:
            strong = hit["signal"] == "malicious-db" or hit.get("distance", 9) <= 1
            entry.update({
                "decision": _DENY if strong else _REVIEW,
                "rule": f"typosquat:{hit['signal']}",
                "evidence": hit,
            })
            summary[entry["decision"]] += 1
            decisions.append(entry)
            continue

        summary[_ALLOW] += 1
        decisions.append(entry)
    return {"decisions": decisions, "summary": summary}
