"""交叉印证映射：技术检测发现 ↔ 检测表模块 的证据关联。

设计要点（plan.md 任务 2 / INV-3）：

- 映射键用 ``Finding.category``（规范分类），不依赖 ``rule_id`` 命名格式，
  也不硬编码条款号（item_id 随模板版本可能变化，模块前缀 A/B/C 稳定）。
- 首期范围（2026-11-01 确认，6 个 category 键承载 7 条语义）：
  ``vulnerability/malicious/license → C2``（EOL/废弃组件在规则侧同样落 vulnerability 类）、
  ``secret → C3``、``version_policy/source_risk → B3``。
- 只陈述事实：每个模块给出"技术证据（自动）"或"人工评估证据"的来源标注，
  不替人工判定下任何结论（未评估 ≠ 不符合）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from opensca_scanner.core.models import Finding

#: ``opensca_scanner/`` 包根（rules/ 挂在包根下）
_PACKAGE_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CROSSWALK_PATH = _PACKAGE_ROOT / "rules" / "composite_crosswalk.yaml"

#: 报告样本组件列表上限（防止长清单撑爆版式；超出部分由 count 体现）
SAMPLE_CAP = 5


@dataclass(frozen=True)
class EvidenceLink:
    """一条"模块 ↔ 证据来源"关联（报告第四章交叉印证表一行）。

    Attributes:
        module: 检测表模块前缀（A1..C5）。
        evidence_kind: ``technical``（自动技术证据）或 ``manual``（人工评估证据）。
        count: 该模块关联的技术发现数（manual 行恒为 0）。
        sample_components: 组件样本（去重、最多 :data:`SAMPLE_CAP` 个）。
        note: 映射说明（来自配置，报告中随行展示）。
    """

    module: str
    evidence_kind: str
    count: int = 0
    sample_components: tuple[str, ...] = field(default_factory=tuple)
    note: str = ""


def load_crosswalk(path: str | Path | None = None) -> dict[str, Any]:
    """加载交叉印证映射配置。

    Args:
        path: 映射 YAML 路径；为空则用包内默认 ``rules/composite_crosswalk.yaml``

    Returns:
        配置字典（links / all_modules）

    Raises:
        FileNotFoundError: 映射文件缺失（fail-closed，与 policy 同规则）
    """
    resolved = Path(path) if path else DEFAULT_CROSSWALK_PATH
    if not resolved.exists():
        raise FileNotFoundError(f"交叉印证映射文件缺失: {resolved}")
    data = yaml.safe_load(resolved.read_text(encoding="utf-8")) or {}
    if "links" not in data or "all_modules" not in data:
        raise ValueError(f"交叉印证映射缺少 links/all_modules 段: {resolved}")
    return data


def build_evidence_links(
    findings: list[Finding],
    config: dict[str, Any],
) -> list[EvidenceLink]:
    """把技术发现按 category 聚合到检测表模块。

    Args:
        findings: 技术检测发现列表（``Report.all_findings`` 原样传入即可）
        config: :func:`load_crosswalk` 的配置字典

    Returns:
        按模块顺序（A→B→C）排列的关联列表；每模块至多一行。
    """
    category_to_module: dict[str, dict[str, Any]] = {}
    module_to_link: dict[str, dict[str, Any]] = {}
    for link in config.get("links", []):
        category_to_module[str(link["category"])] = link
        module_to_link[str(link["module"])] = link

    counts: dict[str, int] = {}
    samples: dict[str, list[str]] = {}
    for f in findings:
        link = category_to_module.get(f.category)
        if link is None:
            continue  # 首期范围外的类别不进交叉印证表
        module = str(link["module"])
        counts[module] = counts.get(module, 0) + 1
        bucket = samples.setdefault(module, [])
        name = (f.component_name or "").strip()
        if name and name not in bucket:
            bucket.append(name)

    rows: list[EvidenceLink] = []
    for module in config.get("all_modules", []):
        module = str(module)
        link = module_to_link.get(module)
        if module in counts:
            rows.append(EvidenceLink(
                module=module,
                evidence_kind="technical",
                count=counts[module],
                sample_components=tuple(samples.get(module, [])[:SAMPLE_CAP]),
                note=str(link["note"]) if link else "",
            ))
        else:
            if link is not None:
                rows.append(EvidenceLink(
                    module=module,
                    evidence_kind="technical",
                    count=0,
                    sample_components=(),
                    note=f"{link['note']}（本次扫描无命中）",
                ))
            else:
                rows.append(EvidenceLink(
                    module=module,
                    evidence_kind="manual",
                    count=0,
                    sample_components=(),
                    note="无自动技术证据，以人工评估结论为准",
                ))
    return rows
