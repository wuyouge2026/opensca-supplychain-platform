"""综合判定策略：技术等级 × 检测表结论 → 综合等级。

设计约束（plan.md CON-2 / INV-2）：

- 呈现层合成：技术等级来自 ``scoring.calculator.get_severity_label``（0-100 越高越危险），
  检测表结论来自 ``checklist.scoring.summarize`` 的 ``ScoreSummary``（得分率越高越好）。
  本模块只做映射，不重算任何一套评分。
- 取严原则（2026-11-01 业务确认）：综合等级 = 两者较严的一方；
  覆盖率不足（grade=NOT_RATED）→ 检测表按"未出等级"处理且综合下限中风险；
  否决门未过 → 检测表按"不合格"处理且综合下限高风险；检测表未开展 → 仅基于技术分并标注。
- 策略表 ``rules/composite_policy.yaml`` 为已确认交付值；文件缺失时 fail-closed，
  不允许静默回退内置默认（宁可不出报告，不出错误结论）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from opensca_scanner.core.checklist.models import Grade, ScoreSummary

#: ``opensca_scanner/`` 包根（rules/ 挂在包根下，与 checklist.manifest 同一定位方式）
_PACKAGE_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_POLICY_PATH = _PACKAGE_ROOT / "rules" / "composite_policy.yaml"

#: 综合等级序数 → 标签（0-100 方向：越高越危险，与技术分同向；INV-4 的方向标注在 context 层补齐）
LABELS: dict[int, str] = {0: "无风险", 1: "低风险", 2: "中风险", 3: "高风险", 4: "极危"}

#: 技术检测等级（get_severity_label 输出的小写形式）→ 综合等级序数
TECH_RANK: dict[str, int] = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class CompositeVerdict:
    """综合判定结果（报告"综合评估结论"页直接消费）。

    Attributes:
        level: 综合等级序数（0-4，越高越危险）。
        label: 综合等级标签（无风险/低风险/中风险/高风险/极危）。
        technical_label: 技术检测等级标签（原样呈现，不重算）。
        checklist_label: 检测表结论标签（优/合格/不合格（否决门未过）/未出等级/未开展）。
        reasons: 降级/压顶原因说明（报告必须逐条展示，保证可解释）。
    """

    level: int
    label: str
    technical_label: str
    checklist_label: str
    reasons: list[str] = field(default_factory=list)


def load_policy(path: str | Path | None = None) -> dict[str, Any]:
    """加载综合判定策略表。

    Args:
        path: 策略 YAML 路径；为空则用包内默认 ``rules/composite_policy.yaml``

    Returns:
        策略字典（ranks / *_floor / coverage_min）

    Raises:
        FileNotFoundError: 策略文件缺失（fail-closed，不静默回退）
    """
    resolved = Path(path) if path else DEFAULT_POLICY_PATH
    if not resolved.exists():
        raise FileNotFoundError(f"综合判定策略文件缺失: {resolved}")
    data = yaml.safe_load(resolved.read_text(encoding="utf-8")) or {}
    if "ranks" not in data:
        raise ValueError(f"综合判定策略缺少 ranks 段: {resolved}")
    return data


def composite_verdict(
    technical_level: str,
    summary: ScoreSummary | None,
    policy: dict[str, Any],
) -> CompositeVerdict:
    """按取严原则合成综合等级。

    Args:
        technical_level: 技术检测等级（``TECH_RANK`` 的键，如 ``high``）
        summary: 检测表合成结果；``None`` 表示检测表评估未开展
        policy: :func:`load_policy` 的策略字典

    Returns:
        :class:`CompositeVerdict`

    Raises:
        KeyError: ``technical_level`` 不是合法技术等级
    """
    tech = TECH_RANK[technical_level]

    if summary is None:
        floor = int(policy.get("no_assessment_floor", 0))
        level = max(tech, floor)
        note = "检测表评估未开展，综合结论仅基于技术检测"
        if floor > tech:
            note += f"（等级下限 {LABELS[floor]}）"
        return CompositeVerdict(level, LABELS[level], LABELS[tech], "未开展", [note])

    reasons: list[str] = []
    if summary.grade == Grade.NOT_RATED:
        # grade_of 已内建覆盖率门槛（<0.9 → NOT_RATED），这里只消费结论并保留原因（INV-2）
        checklist_rank = int(policy["ranks"]["no_grade"])
        checklist_label = "未出等级"
        reason = summary.grade_reason.strip() or "已判定条款或覆盖率不足，检测表不予评级"
        reasons.append(f"检测表{reason}")
    elif not summary.veto_passed:
        # 否决门独立于评分：等级再好也按"不合格"处理（INV-2）
        checklist_rank = int(policy["ranks"]["unqualified"])
        checklist_label = "不合格（否决门未过）"
        reasons.append("存在否决门未通过，独立于得分率判定")
    elif summary.grade == Grade.EXCELLENT:
        checklist_rank = int(policy["ranks"]["excellent"])
        checklist_label = "优"
    else:
        checklist_rank = int(policy["ranks"]["qualified"])
        checklist_label = "合格"

    floor = 0
    if not summary.veto_passed:
        floor = max(floor, int(policy.get("gate_failed_floor", 3)))
        if int(policy["ranks"]["unqualified"]) > checklist_rank:
            reasons.append(f"综合等级按否决门下限 {LABELS[floor]} 呈现")
    if summary.grade == Grade.NOT_RATED:
        floor = max(floor, int(policy.get("no_grade_floor", 2)))
        if int(policy.get("no_grade_floor", 2)) == floor and floor > 0:
            reasons.append(f"综合等级按下限 {LABELS[floor]} 呈现")

    level = max(tech, checklist_rank, floor)
    return CompositeVerdict(level, LABELS[level], LABELS[tech], checklist_label, reasons)
