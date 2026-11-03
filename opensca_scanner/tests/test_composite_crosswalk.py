# -*- coding: utf-8 -*-
"""交叉印证映射单测：按 finding.category → 检测表模块聚合。

对应计划任务 2。映射键用 Finding.category（规范分类，不依赖 rule_id 命名格式、
不硬编码条款号）；未命中映射的模块标注"人工评估证据"（INV-3：只陈述事实，不替人下结论）。
首期范围（2026-11-01 确认，6 个 category 键承载 7 条语义）：
vulnerability/malicious/license→C2，secret→C3，version_policy/source_risk→B3。

API 语义：``build_evidence_links`` 返回**全部模块行**（报告第四章为完整表格）——
有技术映射的模块（C2/C3/B3）恒为 technical 行（0 命中注明"本次扫描无命中"），
无技术映射的模块恒为 manual 行。
"""
from __future__ import annotations

import pytest

from opensca_scanner.core.models import Finding
from opensca_scanner.core.report.composite.crosswalk import (
    EvidenceLink,
    build_evidence_links,
    load_crosswalk,
)


def _finding(category: str, component: str = "lodash@4.17.21", rule_id: str = "X_001") -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_name="测试规则",
        category=category,
        severity="high",
        description="测试发现",
        component_name=component,
    )


def test_links_map_category_to_module():
    """vulnerability 发现 → C2 technical 行，组件样本去重、计数正确。"""
    links = build_evidence_links(
        [_finding("vulnerability", "axios@1.0.0"), _finding("vulnerability", "axios@1.0.0")],
        load_crosswalk(),
    )
    c2 = [l for l in links if l.module == "C2"]
    assert len(c2) == 1
    link = c2[0]
    assert isinstance(link, EvidenceLink)
    assert link.evidence_kind == "technical"
    assert link.count == 2
    assert link.sample_components == ("axios@1.0.0",)


def test_secret_maps_to_c3_version_to_b3():
    """secret → C3；version_policy → B3（两条链路分开聚合）。"""
    links = build_evidence_links(
        [_finding("secret", "config.py"), _finding("version_policy", "lodash@*")],
        load_crosswalk(),
    )
    by_module = {l.module: l for l in links if l.evidence_kind == "technical"}
    assert by_module["C3"].count == 1
    assert by_module["B3"].count == 1


def test_unmapped_categories_are_dropped():
    """首期范围外的 category（code_clone 等）不产生计数，只留"无命中"行。"""
    links = build_evidence_links(
        [_finding("code_clone"), _finding("unknown_new_kind")], load_crosswalk()
    )
    technical = [l for l in links if l.evidence_kind == "technical"]
    assert all(l.count == 0 for l in technical)
    assert all("无命中" in l.note for l in technical)


def test_modules_without_technical_mapping_listed_as_manual():
    """无技术映射的模块 → manual 行（INV-3：只陈述证据来源，不给判定）。"""
    links = build_evidence_links([], load_crosswalk())
    assert len(links) == 14
    manual = {l.module for l in links if l.evidence_kind == "manual"}
    assert manual == {"A1", "A2", "A3", "A4", "B1", "B2", "B4", "B5", "C1", "C4", "C5"}
    technical = {l.module for l in links if l.evidence_kind == "technical"}
    assert technical == {"C2", "C3", "B3"}
    assert all(l.count == 0 and l.sample_components == () for l in links
               if l.evidence_kind == "technical")


def test_sample_components_capped_at_five():
    """组件样本去重且最多保留 5 个（防止报告被长列表撑爆）。"""
    findings = [_finding("vulnerability", f"pkg{i}@1.0.0") for i in range(8)]
    links = build_evidence_links(findings, load_crosswalk())
    c2 = next(l for l in links if l.module == "C2")
    assert len(c2.sample_components) == 5
    assert c2.count == 8


def test_load_crosswalk_missing_file_fails_closed(tmp_path):
    """映射文件缺失 fail-closed（与 policy 同规则）。"""
    with pytest.raises(FileNotFoundError):
        load_crosswalk(tmp_path / "nope.yaml")
