# -*- coding: utf-8 -*-
"""综合判定策略单测：取严映射 / 未出等级降级 / 否决门压顶 / 未开展 / fail-closed。

对应计划任务 1（.project/specs/composite-supply-chain-report/plan.md）。
守护不变量：INV-2（覆盖率不足与否决门不得出好等级）、INV-4（方向标注在 context 层）。
业务口径（2026-11-01 确认）：取严原则。
"""
from __future__ import annotations

import pytest

from opensca_scanner.core.checklist.models import (
    GateResult,
    Grade,
    ModuleScore,
    ScoreSummary,
)
from opensca_scanner.core.report.composite.policy import (
    CompositeVerdict,
    composite_verdict,
    load_policy,
)


def _summary(
    grade: Grade = Grade.QUALIFIED,
    veto_passed: bool = True,
    coverage: float = 1.0,
    judged: int = 14,
    total: int = 14,
    earned: int = 80,
    full: int = 100,
    grade_reason: str = "",
) -> ScoreSummary:
    """构造真实 ScoreSummary（与 checklist.scoring.summarize 输出同构）。"""
    s = ScoreSummary()
    s.overall = ModuleScore(name="合计", earned=earned, full=full, judged=judged, total=total)
    s.coverage = coverage
    s.veto_passed = veto_passed
    s.grade = grade
    s.grade_reason = grade_reason
    s.gates = [GateResult(no=1, item="恶意组件", result="通过" if veto_passed else "不通过")]
    return s


def test_composite_verdict_takes_stricter_side():
    """技术=高风险(3) × 检测表=合格(1) → 综合=高风险（取严）。"""
    v = composite_verdict("high", _summary(), load_policy())
    assert isinstance(v, CompositeVerdict)
    assert v.level == 3
    assert v.label == "高风险"
    assert v.technical_label == "高风险"
    assert v.checklist_label == "合格"
    assert v.reasons == []


def test_composite_verdict_not_rated_low_coverage_floors_medium():
    """覆盖率不足 → 检测表"未出等级"，综合至少中风险并带原因（INV-2）。"""
    s = _summary(grade=Grade.NOT_RATED, coverage=0.5, judged=6, total=14,
                 grade_reason="覆盖率 50.0% < 90%，不予评级")
    v = composite_verdict("none", s, load_policy())
    assert v.level == 2
    assert v.label == "中风险"
    assert v.checklist_label == "未出等级"
    assert any("覆盖率" in r for r in v.reasons)


def test_composite_verdict_gate_failed_floors_high():
    """否决门未过（即使等级合格）→ 综合至少高风险（INV-2）。"""
    s = _summary(grade=Grade.QUALIFIED, veto_passed=False, coverage=1.0)
    v = composite_verdict("low", s, load_policy())
    assert v.level >= 3
    assert v.checklist_label == "不合格（否决门未过）"
    assert any("否决门" in r for r in v.reasons)


def test_composite_verdict_gate_failed_beats_not_rated_floor():
    """否决门未过 + 未出等级 → 两个下限取更严（高风险，非中风险）。"""
    s = _summary(grade=Grade.NOT_RATED, veto_passed=False, coverage=0.5,
                 grade_reason="覆盖率 50.0% < 90%，不予评级")
    v = composite_verdict("none", s, load_policy())
    assert v.level >= 3


def test_composite_verdict_checklist_missing_flags_incomplete():
    """检测表未开展 → 综合=技术等级并标注未开展（AC-006），不虚构 0 分（INV-3）。"""
    v = composite_verdict("medium", None, load_policy())
    assert v.level == 2
    assert v.checklist_label == "未开展"
    assert any("未开展" in r for r in v.reasons)


def test_composite_verdict_technical_worse_than_checklist():
    """技术=极危(4) × 检测表=优(0) → 综合=极危（取严另一方向）。"""
    v = composite_verdict("critical", _summary(grade=Grade.EXCELLENT), load_policy())
    assert v.level == 4
    assert v.label == "极危"
    assert v.checklist_label == "优"


@pytest.mark.parametrize("level,expected", [
    ("none", 0), ("low", 1), ("medium", 2), ("high", 3), ("critical", 4),
])
def test_technical_levels_map_to_rank(level, expected):
    """技术等级全枚举映射（无检测表输入时不抬高：no_assessment_floor=0）。"""
    v = composite_verdict(level, None, load_policy())
    assert v.level == expected


def test_load_policy_missing_file_fails_closed(tmp_path):
    """策略文件缺失必须 fail-closed，不允许静默用内置默认。"""
    with pytest.raises(FileNotFoundError):
        load_policy(tmp_path / "nope.yaml")
