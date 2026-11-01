#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""合规框架 → 检查表条款合成器（R-16）。

为什么需要：G-15 的框架映射（NIST SSDF / EU CRA / 等保 2.0）此前只出报告层
覆盖率，与检查表引擎（ChecklistItem/ItemResponse/scoring）是两套口径。
本模块把框架条款合成为**检查表引擎原生结构**（同 shape、同 Verdict 语义），
从而：①框架条款可进检查表评估流程（人工复核 machine 结论）；②评估结果
复用既有 scoring/渲染，不再另起一套报告格式。

映射语义（与 G-15 覆盖度推导一致）：
  covered=True  → machine_verdict=PASS（证据=命中的 rule 前缀/检测器）
  covered=False → machine_verdict=MANUAL（证据如实写"本轮扫描无该条款证据"，
                  **不得伪造成 FAIL**——无证据 ≠ 不合格，留给人工判定）
"""
from __future__ import annotations

from typing import Any

from opensca_scanner.core.checklist.models import (
    ChecklistItem,
    ChecklistSection,
    ItemResponse,
    Verdict,
)
from opensca_scanner.core.compliance_frameworks import evaluate


def framework_checklist(
    framework_ids: list[str],
    findings: list[dict[str, Any]],
    summary: dict[str, Any],
) -> dict[str, Any]:
    """框架条款 → 检查表引擎原生结构。

    Returns:
        {
          sections: [ChecklistSection, ...]（每框架一条 + 全局汇总条），
          items: [ChecklistItem, ...]，
          responses: [ItemResponse, ...]（machine 结论 + 结构化证据），
          score_hint: {covered, total, ratio}
        }
    """
    mapping = evaluate(framework_ids, findings, summary)
    sections: list[ChecklistSection] = []
    items: list[ChecklistItem] = []
    responses: list[ItemResponse] = []
    covered_total = 0
    total = 0

    for fw in mapping.get("frameworks") or []:
        fw_id = fw["id"]
        fw_name = fw["name"]
        sections.append(ChecklistSection(
            path=f"合规框架/{fw_name}",
            name=fw_name,
            level=1,
            parent_path="合规框架",
            sort_order=len(sections),
            item_count=len(fw.get("controls") or []),
        ))
        for idx, ctl in enumerate(fw.get("controls") or [], start=1):
            total += 1
            covered = bool(ctl.get("covered"))
            covered_total += 1 if covered else 0
            item_id = f"{fw_id.upper()}-{idx}"
            items.append(ChecklistItem(
                item_id=item_id,
                section=f"合规框架/{fw_name}",
                l1=fw_name,
                l2="",
                content=f"[{ctl['id']}] {ctl['title']}",
                content_raw=f"[{ctl['id']}] {ctl['title']}",
                category="管理",
                module=fw_id,
                auto_rule="compliance_framework_mapping",
            ))
            # 口径对齐检查表枚举：covered→符合；无证据→未评估（不是不符合！）
            verdict = Verdict.CONFORM if covered else Verdict.NOT_ASSESSED
            evidence_checks = [
                f"{c['check']}：{'有证据' if c['covered'] else '本轮无证据'}"
                for c in ctl.get("evidence") or []
            ]
            responses.append(ItemResponse(
                item_id=item_id,
                machine_verdict=verdict,
                machine_rule="compliance_framework_mapping",
                machine_evidence=(
                    f"条款 {ctl['id']}（{fw_name}）："
                    + "；".join(evidence_checks)
                ),
                machine_evidence_json=ctl.get("evidence") or [],
            ))

    return {
        "sections": sections,
        "items": items,
        "responses": responses,
        "score_hint": {
            "covered": covered_total,
            "total": total,
            "ratio": round(covered_total / total, 3) if total else 0.0,
        },
    }
