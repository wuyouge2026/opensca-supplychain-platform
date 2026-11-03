# -*- coding: utf-8 -*-
"""综合报告渲染器单测：模板/清单绑定、strict 拒绝半成品（INV-5）、未开展降级可渲染。

对应计划任务 5。渲染依赖随包分发的 composite 模板与映射清单，缺失时跳过。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from opensca_scanner.core.report.composite.renderer import (
    CompositeDocxRenderer,
    default_manifest_path,
    default_template_path,
)
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parent))
from test_checklist_renderer import make_blocks   # 服务侧装配的章节数据（同目录测试模块）

ASSETS_READY = default_template_path().exists() and default_manifest_path().exists()
requires_assets = pytest.mark.skipif(not ASSETS_READY, reason="composite 模板或清单未随包分发")


@pytest.fixture()
def context_factory():
    """用 test_composite_context 的构造方式生成合法上下文（避免跨文件 import fixture）。"""
    from opensca_scanner.core.checklist import (
        ChecklistItem,
        Facts,
        ItemResponse,
        Verdict,
        resolve_response,
    )
    from opensca_scanner.core.report.composite.context import build_composite_context

    tech = {
        "overall_score": 67.0,
        "overall_label": "高风险",
        "severity_counts": {"critical": 1, "high": 3, "medium": 8, "low": 2, "none": 142},
        "radar": {"malicious": 95, "vulnerability": 70, "source_risk": 48,
                  "version_policy": 42, "license": 0, "deprecated": 35},
        "total_components": 156,
        "components": [
            {"name": "event-stream", "version": "3.3.4", "license": "MIT",
             "risk_score": 95.0, "severity_cn": "极危", "findings_count": 1},
        ],
        "recommendations": [
            {"priority": "P0", "component": "event-stream@3.3.4", "issue": "恶意包",
             "suggestion": "立即移除"},
        ],
        "findings": [
            {"rule_id": "VULN_001", "rule_name": "已知漏洞", "category": "vulnerability",
             "severity": "high", "description": "CVE-2023-1234", "component_name": "axios@0.18.0"},
            {"rule_id": "SECRET_001", "rule_name": "凭据泄漏", "category": "secret",
             "severity": "high", "description": "hardcoded key", "component_name": "src/config.py"},
        ],
    }
    facts = Facts(components_total=156, components_with_vulns=12,
                  findings_by_severity={"critical": 1, "high": 3})
    items = [
        ChecklistItem(item_id="A1-1", section="安全管理", l1="供应链安全制度",
                      content="条款 A1-1", key_item=True, module="A1"),
        ChecklistItem(item_id="C2-1", section="技术防护", l1="使用第三方组件安全情况",
                      content="条款 C2-1", module="C2", auto_rule="R1"),
    ]
    responses = {
        "A1-1": resolve_response(ItemResponse(item_id="A1-1", manual_verdict=Verdict.CONFORM,
                                              actor="测试员")),
        "C2-1": resolve_response(ItemResponse(item_id="C2-1", manual_verdict=Verdict.NON_CONFORM,
                                              note="存在未审核组件", actor="测试员")),
    }
    def _build(**overrides):
        return build_composite_context(
            technical=overrides.get("technical", tech),
            items=overrides.get("items", items),
            responses=overrides.get("responses", responses),
            facts=facts,
            params={"no": "SSR-2026-001", "class": "受控"},
            blocks=overrides.get("blocks", make_blocks()),
        )
    return _build


def test_renderer_binds_composite_assets():
    """渲染器默认绑定 composite 模板与清单（非 checklist）。"""
    r = CompositeDocxRenderer()
    assert r.template_path.name == "composite_template.docx"
    assert r.manifest["template"] == "composite_template.docx"
    assert not r.manifest_problems, f"清单自检失败: {r.manifest_problems}"


@requires_assets
def test_render_produces_docx(context_factory, tmp_path):
    """合法上下文 → 可打开的 docx（PK 头），无残留占位。"""
    out = CompositeDocxRenderer().render(context_factory(), tmp_path / "r.docx",
                                         params={"no": "SSR-2026-001", "class": "受控"})
    assert Path(out).exists()
    data = Path(out).read_bytes()
    assert data[:2] == b"PK"
    assert len(data) > 10_000


@requires_assets
def test_strict_rejects_incomplete_context(context_factory, tmp_path):
    """缺根键 + strict=True → 拒绝产出（INV-5：不产半成品）。"""
    ctx = context_factory()
    ctx.pop("tech_summary")
    with pytest.raises(ValueError, match="tech_summary"):
        CompositeDocxRenderer().render(ctx, tmp_path / "bad.docx", strict=True)
    assert not (tmp_path / "bad.docx").exists()


@requires_assets
def test_renders_without_checklist(context_factory, tmp_path):
    """检测表未开展 → 降级可渲染（AC-006），综合判定标注未开展。"""
    ctx = context_factory(items=[], responses={})
    out = CompositeDocxRenderer().render(ctx, tmp_path / "r2.docx",
                                         params={"no": "SSR-2026-002"})
    assert Path(out).exists()
    assert Path(out).read_bytes()[:2] == b"PK"


@requires_assets
def test_non_strict_draft_allows_missing_block(context_factory, tmp_path):
    """strict 校验能点名缺失块；非严格模式（草稿）允许缺块产出。"""
    ctx = context_factory()
    ctx.pop("policy_table")
    r = CompositeDocxRenderer()
    problems = r.validate(ctx, strict=True)
    assert any("policy_table" in w for w in problems)   # strict 检查点名缺块
    out = r.render(ctx, tmp_path / "draft.docx", strict=False)  # 草稿可产出
    assert Path(out).exists()
