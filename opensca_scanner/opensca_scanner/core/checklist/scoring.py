"""合成引擎：计分、覆盖率、材料缺口、否决门、成熟度、等级与结论。

设计约束（与报告模板、映射清单同源，改动需同步三处）：

1. **分母只算「已判定」**：未评估与不适用不计入分母，因此"少填"不会让得分率变好看；
   另用 **coverage（覆盖率）** 兜住"少填多得"——覆盖率不达标就不出等级结论。
2. **否决门独立于评分**：门不过就是不过，得分率照算，两者互不掩盖。
3. **冲突取更严一方**（见 :mod:`models.resolve_response`），豁免是唯一出口且计入豁免率。
"""

from __future__ import annotations

from typing import Any

from .models import (
    VERDICT_SCORE,
    ChecklistItem,
    Facts,
    GateResult,
    Grade,
    ItemResponse,
    ModuleScore,
    ScoreSummary,
    Verdict,
)

#: 报告模块 → 归属的大模块（A 组织管理 / B 供应活动 / C 技术能力）
GROUP_OF_MODULE = {
    "A": "组织管理（A）",
    "B": "供应活动（B）",
    "C": "技术能力（C）",
}

#: 报告第三章的子模块顺序（与模板表格顺序一致）
MODULE_ORDER = [
    "A1", "A2", "A3", "A4",
    "B1", "B2", "B3", "B4", "B5",
    "C1", "C2", "C3", "C4", "C5",
]

MODULE_NAME = {
    "A1": "A1 机构管理", "A2": "A2 制度管理", "A3": "A3 人员管理", "A4": "A4 知识产权管理",
    "B1": "B1 基本流程", "B2": "B2 软件开发", "B3": "B3 软件交付", "B4": "B4 软件运维",
    "B5": "B5 软件废止",
    "C1": "C1 开发环境", "C2": "C2 开源组件", "C3": "C3 源代码", "C4": "C4 软件制品",
    "C5": "C5 配套文档",
}

DEFAULT_THRESHOLDS: dict[str, Any] = {
    "coverage_min": 0.9,
    "grade_bands": {"excellent_min": 91.0, "qualified_min": 60.0},
    "maturity": {"advanced": 0.85, "enhanced": 0.60},
    "exemption_max_for_pass": 0.20,
}


def _as_module(item: ChecklistItem) -> str:
    """取条款归属模块；缺省时按 item_id 前缀（A2-3 → A2）推断。"""
    if item.module:
        return item.module
    prefix = item.item_id.split("-", 1)[0]
    return prefix or "A1"


def score_modules(
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
) -> tuple[list[ModuleScore], dict[str, ModuleScore], ModuleScore]:
    """按模块计分。

    Args:
        items: 全部条款
        responses: item_id → 已消解的应答

    Returns:
        (各子模块得分, 大模块合计 A/B/C, 总计)
    """
    buckets: dict[str, ModuleScore] = {}
    for item in items:
        module = _as_module(item)
        bucket = buckets.get(module)
        if bucket is None:
            bucket = ModuleScore(name=module)
            buckets[module] = bucket
        bucket.total += 1
        response = responses.get(item.item_id)
        verdict = response.effective_verdict if response else Verdict.NOT_ASSESSED
        value = VERDICT_SCORE.get(verdict)
        if value is None:
            continue
        bucket.earned += value
        bucket.full += 2
        bucket.judged += 1

    ordered = [buckets[key] for key in MODULE_ORDER if key in buckets]
    ordered += [buckets[key] for key in sorted(buckets) if key not in MODULE_ORDER]

    groups: dict[str, ModuleScore] = {}
    for key in ("A", "B", "C"):
        group = ModuleScore(name=GROUP_OF_MODULE[key])
        for bucket in ordered:
            if bucket.name.startswith(key):
                group.earned += bucket.earned
                group.full += bucket.full
                group.judged += bucket.judged
                group.total += bucket.total
        groups[key] = group

    overall = ModuleScore(name="合计")
    for group in groups.values():
        overall.earned += group.earned
        overall.full += group.full
        overall.judged += group.judged
        overall.total += group.total
    return ordered, groups, overall


def collect_missing_materials(
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
) -> list[dict[str, Any]]:
    """汇总「未评估」条款为待补充材料清单（客户交付场景的核心产物）。

    只收未评估——未评估的含义是"材料未提供、无法核验"，**不代表条款不满足**；
    不符合的条款不进本清单（它已经有结论了）。

    Returns:
        每个元素含 ``section`` / ``l1`` / ``item_id`` / ``content``，按检查域与条款号排序
    """
    pending: list[dict[str, Any]] = []
    for item in items:
        response = responses.get(item.item_id)
        verdict = response.effective_verdict if response else Verdict.NOT_ASSESSED
        if verdict is not Verdict.NOT_ASSESSED:
            continue
        pending.append({
            "section": item.section,
            "l1": item.l1,
            "item_id": item.item_id,
            "content": item.content,
            "category": item.category,
        })
    pending.sort(key=lambda row: (row["section"], row["item_id"]))
    return pending


def group_missing_materials(pending: list[dict[str, Any]]) -> dict[str, int]:
    """按检查域统计待补材料数量（报告 3.1 / 附录 A 用）。"""
    counter: dict[str, int] = {}
    for row in pending:
        section = str(row.get("section") or "未分类")
        counter[section] = counter.get(section, 0) + 1
    return counter


def evaluate_gates(facts: Facts) -> list[GateResult]:
    """准入否决门 7 项。返回值永远是 7 项，不因数据缺失而少项。"""
    scanned = facts.scans_completed > 0 or facts.components_total > 0

    # 1. 不含中危以上安全漏洞
    if not scanned and facts.finding_total == 0:
        gate1 = GateResult(1, "不含中危以上安全漏洞", "未评估", "无扫描数据，无法判定")
    elif facts.above_medium == 0:
        gate1 = GateResult(1, "不含中危以上安全漏洞", "通过",
                           f"{facts.finding_total} 条发现中无中危及以上")
    else:
        gate1 = GateResult(
            1, "不含中危以上安全漏洞", "不通过",
            f"{facts.above_medium}/{facts.finding_total} 条为中危及以上"
            f"（critical {facts.severity('critical')} / high {facts.severity('high')}"
            f" / medium {facts.severity('medium')}）",
        )

    # 2. 不存在许可证冲突
    if facts.license_total <= 0:
        gate2 = GateResult(2, "不存在许可证冲突", "未评估", "无许可证判定数据")
    elif facts.license_deny > 0:
        gate2 = GateResult(2, "不存在许可证冲突", "不通过", f"命中 DENY {facts.license_deny} 项")
    else:
        gate2 = GateResult(2, "不存在许可证冲突", "通过",
                           f"{facts.license_total} 项判定：ALLOW {facts.license_allow}"
                           f" / REVIEW {facts.license_review} / DENY 0")

    # 3. 有替代品（防停更断供）
    if facts.has_alternative_analysis is None:
        gate3 = GateResult(3, "有替代品（防停更断供）", "未评估", "未提供替代品与停更/断供分析")
    elif facts.has_alternative_analysis:
        gate3 = GateResult(3, "有替代品（防停更断供）", "通过", "已提供替代品与停更分析")
    else:
        gate3 = GateResult(3, "有替代品（防停更断供）", "不通过", "未做替代品与停更分析")

    # 4. 已开展软件成分分析，掌握依赖关系
    if not scanned:
        gate4 = GateResult(4, "已开展软件成分分析，掌握依赖关系", "未评估", "无扫描数据")
    elif facts.sbom_count > 0 or facts.topology_nodes > 0:
        gate4 = GateResult(
            4, "已开展软件成分分析，掌握依赖关系", "通过",
            f"{facts.components_total} 个组件 + SBOM {facts.sbom_count} 份"
            f" + 依赖拓扑 {facts.topology_nodes} 节点 / {facts.topology_edges} 边",
        )
    else:
        gate4 = GateResult(4, "已开展软件成分分析，掌握依赖关系", "不通过",
                           "无 SBOM 与依赖拓扑记录")

    # 5. 已通过漏洞检测并收录至软件资产库
    if not scanned:
        gate5 = GateResult(5, "已通过漏洞检测并收录至软件资产库", "未评估", "无扫描数据")
    elif facts.asset_count == 0:
        gate5 = GateResult(5, "已通过漏洞检测并收录至软件资产库", "不通过", "资产清单为空")
    elif facts.components_total > 0 and facts.asset_count < facts.components_total:
        gate5 = GateResult(5, "已通过漏洞检测并收录至软件资产库", "部分通过",
                           f"资产 {facts.asset_count} 条 < 组件 {facts.components_total} 个")
    else:
        gate5 = GateResult(5, "已通过漏洞检测并收录至软件资产库", "通过",
                           f"资产清单 {facts.asset_count} 条，覆盖扫描组件")

    # 6. 仅从内部软件资产库下载引用
    if facts.external_registry_only is None:
        gate6 = GateResult(6, "仅从内部软件资产库下载引用", "未评估", "未提供内部资产库材料")
    elif facts.external_registry_only:
        gate6 = GateResult(6, "仅从内部软件资产库下载引用", "不通过",
                           "依赖直接由外部源解析，未收口到内部资产库")
    else:
        gate6 = GateResult(6, "仅从内部软件资产库下载引用", "通过", "依赖来自内部资产库")

    # 7. 制品许可证信息完整规范
    if facts.license_total <= 0:
        gate7 = GateResult(7, "制品许可证信息完整规范", "未评估", "无许可证判定数据")
    elif facts.license_undeclared > 0:
        gate7 = GateResult(7, "制品许可证信息完整规范", "部分通过",
                           f"{facts.license_undeclared} 个组件未声明许可证，属待整改")
    else:
        gate7 = GateResult(7, "制品许可证信息完整规范", "通过",
                           f"{facts.license_total}/{facts.license_total} 个组件已声明并完成策略判定")

    return [gate1, gate2, gate3, gate4, gate5, gate6, gate7]


def evaluate_maturity(
    modules: list[ModuleScore],
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
    thresholds: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """成熟度评估：按**检查域**取木桶最低级（依模板 T40 的三级模型）。

    Returns:
        ``{"level": ..., "reason": ..., "stages": [{"domain":..,"rate":..,"level":..}]}``
    """
    config = (thresholds or DEFAULT_THRESHOLDS)["maturity"]
    advanced = float(config.get("advanced", 0.85))
    enhanced = float(config.get("enhanced", 0.60))

    buckets: dict[str, ModuleScore] = {}
    for item in items:
        section = item.section or "未分类"
        bucket = buckets.get(section)
        if bucket is None:
            bucket = ModuleScore(name=section)
            buckets[section] = bucket
        bucket.total += 1
        response = responses.get(item.item_id)
        verdict = response.effective_verdict if response else Verdict.NOT_ASSESSED
        value = VERDICT_SCORE.get(verdict)
        if value is None:
            continue
        bucket.earned += value
        bucket.full += 2
        bucket.judged += 1

    stages: list[dict[str, Any]] = []
    pending_domains: list[str] = []
    levels: list[int] = []
    for name in sorted(buckets):
        bucket = buckets[name]
        if bucket.rate is None:
            pending_domains.append(name)
            stages.append({"domain": name, "rate": None, "rate_text": bucket.rate_text,
                           "level": "未评估"})
            continue
        ratio = bucket.rate / 100
        if ratio >= advanced:
            level = 3
        elif ratio >= enhanced:
            level = 2
        else:
            level = 1
        levels.append(level)
        stages.append({"domain": name, "rate": bucket.rate, "rate_text": bucket.rate_text,
                       "level": level})

    if pending_domains or not levels:
        reason = "存在无判定项的检查域（" + "、".join(pending_domains or ["全部"]) + "），按木桶原则无法定级"
        return {"level": 0, "level_text": "未评估", "reason": reason, "stages": stages}

    lowest = min(levels)
    level_text = {1: "基础级（1 级）", 2: "增强级（2 级）", 3: "先进级（3 级）"}[lowest]
    reason = f"按检查域取最低：{min(levels)} 级（最弱检查域决定整体等级）"
    return {"level": lowest, "level_text": level_text, "reason": reason, "stages": stages}


def grade_of(
    overall: ModuleScore,
    coverage: float,
    thresholds: dict[str, Any] | None = None,
) -> tuple[Grade, str]:
    """条款符合性等级。

    覆盖率不达标时**不出等级**（Q3 口径）：覆盖率低说明分母不完整，
    此时给"合格/优秀"会掩盖未评估的部分。
    """
    config = thresholds or DEFAULT_THRESHOLDS
    coverage_min = float(config.get("coverage_min", 0.9))
    bands = config.get("grade_bands", {})
    excellent_min = float(bands.get("excellent_min", 90.0))
    qualified_min = float(bands.get("qualified_min", 60.0))

    if overall.rate is None:
        return Grade.NOT_RATED, "无已判定条款，无法评级"
    if coverage < coverage_min:
        return Grade.NOT_RATED, (f"覆盖率 {coverage:.1%} < {coverage_min:.0%}，"
                                "分母不完整，不据此出具等级结论")
    if overall.rate >= excellent_min:
        return Grade.EXCELLENT, f"得分率 {overall.rate}% > {excellent_min}%"
    if overall.rate >= qualified_min:
        return Grade.QUALIFIED, f"得分率 {overall.rate}% ≥ {qualified_min}%"
    return Grade.UNQUALIFIED, f"得分率 {overall.rate}% < {qualified_min}%"


def conclusion_of(
    grade: Grade,
    veto_passed: bool,
    exemption_ratio: float,
    thresholds: dict[str, Any] | None = None,
) -> str:
    """总体结论。三条硬规则（Q3）：

    1. 否决门未全部通过 → 不达标；
    2. 等级不合格 → 不达标；等级不予评级 → 不予评级；
    3. 冲突豁免率超阈值 → 不得判达标（豁免是"以实测为准"的唯一出口，必须可度量）。
    """
    config = thresholds or DEFAULT_THRESHOLDS
    exemption_max = float(config.get("exemption_max_for_pass", 0.20))

    if not veto_passed:
        return "不达标"
    if grade is Grade.UNQUALIFIED:
        return "不达标"
    if grade is Grade.NOT_RATED:
        return "不予评级"
    if exemption_ratio > exemption_max:
        return "不予评级"
    if grade is Grade.EXCELLENT:
        return "达标"
    return "基本达标"


def summarize(
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
    facts: Facts,
    thresholds: dict[str, Any] | None = None,
) -> ScoreSummary:
    """把条款、应答与技术事实合成为报告直接可用的评分摘要。"""
    config = thresholds or DEFAULT_THRESHOLDS
    modules, groups, overall = score_modules(items, responses)

    counts: dict[str, int] = {verdict.value: 0 for verdict in Verdict}
    conflicts: list[str] = []
    exemptions: list[str] = []
    for item in items:
        response = responses.get(item.item_id)
        verdict = response.effective_verdict if response else Verdict.NOT_ASSESSED
        counts[verdict.value] = counts.get(verdict.value, 0) + 1
        if response is not None and response.conflict is not None:
            conflicts.append(item.item_id)
        if response is not None and response.exempt:
            exemptions.append(item.item_id)

    pending = collect_missing_materials(items, responses)
    coverage = round(overall.judged / overall.total, 4) if overall.total else 0.0
    gates = evaluate_gates(facts)
    veto_passed = all(gate.result == "通过" for gate in gates)
    grade, grade_reason = grade_of(overall, coverage, config)

    summary = ScoreSummary(
        modules=modules,
        groups=groups,
        overall=overall,
        counts=counts,
        coverage=coverage,
        conflicts=conflicts,
        exemptions=exemptions,
        missing_materials=pending,
        gates=gates,
        veto_passed=veto_passed,
        grade=grade,
        grade_reason=grade_reason,
    )
    summary.conclusion = conclusion_of(grade, veto_passed, summary.exemption_ratio, config)
    return summary
