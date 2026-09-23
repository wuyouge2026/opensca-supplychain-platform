"""技术侧自动回填规则引擎。

**只回填"交付物/平台记录能说话"的条款**：规则输入全部是 :class:`Facts`（平台里数得出来的数），
不读文件、不调外部服务、不做推断。取不到数据时返回 ``None``（不预填），
绝不把"没数据"写成"符合"或"不符合"——这是本模块最重要的一条红线。

制度类条款（"是否制定了…办法/机制"）**永远不由机器预填**：实现方式是不给这些条款绑定
``auto_rule``（见 :func:`is_autofillable`）。机器没有资格替被评估方判定"有没有制度"。
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .models import ChecklistItem, Facts, ItemResponse, Verdict

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AutoFillResult:
    """单条规则的回填结果。

    ``evidence``（给人看的文本）与 ``evidence_json``（给界面用的结构化证据）必须
    在**同一处一起写**：分开写就会出现"报告写 51 条、界面写 13 条"的两套口径。
    守门用例：``test_规则_结论必带文本与结构化证据``。
    """

    verdict: Verdict
    evidence: str
    evidence_json: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class AutoFillRule:
    """自动回填规则。

    Attributes:
        code: 规则码（R1..R12），写入条款的 ``auto_rule`` 字段
        title: 规则名（供界面/清单展示）
        item_hint: 适用的条款特征说明（供导入时绑定规则时人工核对）
        evaluate: ``Facts -> AutoFillResult | None``；``None`` 表示"没数据，不预填"
    """

    code: str
    title: str
    item_hint: str
    evaluate: Callable[[Facts], AutoFillResult | None]


def _scanned(facts: Facts) -> bool:
    """是否已有可用的扫描数据。"""
    return facts.scans_completed > 0 or facts.components_total > 0


def _evidence(kind: str, **fields: Any) -> dict[str, Any]:
    """构造一条结构化证据（键名与设计 §3.2 的 ``machine_evidence_json`` 对齐）。

    ``url`` 里用 ``{projectId}`` 占位：规则只拿得到 :class:`Facts`（不含项目 ID），
    由调用方（Java 侧）替换成真实项目，前端据此可以点进明细页。
    """
    return {"type": kind, **fields}


def _license_evidence(facts: Facts) -> dict[str, Any]:
    """许可证判定的结构化证据（R4 / R8 / R12 共用，避免三处各拼一份）。"""
    return _evidence(
        "LICENSE_EVAL",
        total=facts.license_total,
        allow=facts.license_allow,
        review=facts.license_review,
        deny=facts.license_deny,
        undeclared=facts.license_undeclared,
        url="/api/license-policy/evaluate?projectId={projectId}",
    )


def _rule_above_medium(facts: Facts) -> AutoFillResult | None:
    """R1 是否含中危以上安全漏洞。"""
    if not _scanned(facts) and facts.finding_total == 0:
        return None
    if facts.above_medium > 0:
        return AutoFillResult(
            Verdict.NON_CONFORM,
            f"实测 {facts.above_medium}/{facts.finding_total} 条为中危及以上"
            f"（critical {facts.severity('critical')} / high {facts.severity('high')}"
            f" / medium {facts.severity('medium')}）",
            evidence_json=(_evidence(
                "FINDING_LIST",
                severity="medium",
                count=facts.above_medium,
                critical=facts.severity("critical"),
                high=facts.severity("high"),
                medium=facts.severity("medium"),
                url="/api/findings?projectId={projectId}&severity=medium",
            ),),
        )
    return AutoFillResult(Verdict.CONFORM, f"{facts.finding_total} 条发现中无中危及以上",
                          evidence_json=(_evidence("FINDING_LIST", severity="medium", count=0,
                                                  total=facts.finding_total,
                                                  url="/api/findings?projectId={projectId}"),))


def _rule_eol_component(facts: Facts) -> AutoFillResult | None:
    """R2 是否使用存在高危漏洞或已停止维护的组件。"""
    if not _scanned(facts):
        return None
    if facts.eol_components:
        return AutoFillResult(
            Verdict.NON_CONFORM,
            "存在已停止维护的主版本：" + "、".join(facts.eol_components[:6]),
            evidence_json=(_evidence("EOL_COMPONENT", count=len(facts.eol_components),
                                     components=list(facts.eol_components[:6])),),
        )
    if facts.components_with_vulns > 0:
        return AutoFillResult(
            Verdict.NON_CONFORM,
            f"{facts.components_with_vulns}/{facts.components_total} 个组件命中漏洞",
            evidence_json=(_evidence("COMPONENT_VULN", count=facts.components_with_vulns,
                                     total=facts.components_total),),
        )
    return AutoFillResult(Verdict.CONFORM, "未发现停止维护或命中漏洞的组件",
                          evidence_json=(_evidence("COMPONENT_VULN", count=0,
                                                  total=facts.components_total),))


def _rule_sca_capability(facts: Facts) -> AutoFillResult | None:
    """R3 是否开展软件成分分析、掌握依赖关系。"""
    if not _scanned(facts):
        return None
    if facts.sbom_count > 0 or facts.topology_nodes > 0:
        return AutoFillResult(
            Verdict.CONFORM,
            f"{facts.components_total} 个组件 + SBOM {facts.sbom_count} 份"
            f" + 依赖拓扑 {facts.topology_nodes} 节点 / {facts.topology_edges} 边",
            evidence_json=(
                _evidence("SBOM", count=facts.sbom_count,
                          url="/api/sbom?projectId={projectId}"),
                _evidence("GRAPH", nodeCount=facts.topology_nodes, edgeCount=facts.topology_edges,
                          url="/api/projects/{projectId}/supply-chain-graph"),
            ),
        )
    return AutoFillResult(Verdict.NON_CONFORM, "无 SBOM 与依赖拓扑记录",
                          evidence_json=(_evidence("SBOM", count=0),
                                        _evidence("GRAPH", nodeCount=0, edgeCount=0)))


def _rule_license_compliance(facts: Facts) -> AutoFillResult | None:
    """R4 制品许可证信息是否完整规范。"""
    if facts.license_total <= 0:
        return None
    if facts.license_deny > 0:
        return AutoFillResult(Verdict.NON_CONFORM, f"命中 DENY 许可证 {facts.license_deny} 项",
                              evidence_json=(_license_evidence(facts),))
    if facts.license_undeclared > 0 or facts.license_review > 0:
        return AutoFillResult(
            Verdict.PARTIAL,
            f"{facts.license_total} 项已判定，但未声明 {facts.license_undeclared} 项、"
            f"需人工审查 {facts.license_review} 项",
            evidence_json=(_license_evidence(facts),),
        )
    return AutoFillResult(
        Verdict.CONFORM,
        f"{facts.license_total}/{facts.license_total} 项已声明并完成策略判定，无 DENY",
        evidence_json=(_license_evidence(facts),),
    )


def _rule_component_inventory(facts: Facts) -> AutoFillResult | None:
    """R5 是否对第三方组件开展检测并形成组件清单。"""
    if not _scanned(facts):
        return None
    if facts.asset_count > 0 and facts.sbom_count > 0:
        return AutoFillResult(
            Verdict.CONFORM,
            f"组件清单 {facts.asset_count} 条 + SBOM {facts.sbom_count} 份",
            evidence_json=(_evidence("ASSET_LIST", count=facts.asset_count),
                           _evidence("SBOM", count=facts.sbom_count)),
        )
    if facts.asset_count > 0:
        return AutoFillResult(Verdict.PARTIAL, f"仅有组件清单 {facts.asset_count} 条，缺 SBOM",
                              evidence_json=(_evidence("ASSET_LIST", count=facts.asset_count),
                                             _evidence("SBOM", count=0)))
    return AutoFillResult(Verdict.NON_CONFORM, "无组件清单",
                          evidence_json=(_evidence("ASSET_LIST", count=0),))


def _rule_asset_registry(facts: Facts) -> AutoFillResult | None:
    """R6 是否通过漏洞检测并收录至软件资产库。"""
    if not _scanned(facts) or facts.components_total <= 0:
        return None
    if facts.asset_count >= facts.components_total:
        return AutoFillResult(
            Verdict.CONFORM,
            f"资产清单 {facts.asset_count} 条，覆盖扫描到的 {facts.components_total} 个组件",
            evidence_json=(_evidence("ASSET_COVERAGE", assets=facts.asset_count,
                                     components=facts.components_total),),
        )
    if facts.asset_count > 0:
        return AutoFillResult(
            Verdict.PARTIAL,
            f"资产清单 {facts.asset_count} 条，少于扫描组件 {facts.components_total} 个",
            evidence_json=(_evidence("ASSET_COVERAGE", assets=facts.asset_count,
                                     components=facts.components_total),),
        )
    return AutoFillResult(Verdict.NON_CONFORM, "资产清单为空",
                          evidence_json=(_evidence("ASSET_COVERAGE", assets=0,
                                                  components=facts.components_total),))


def _rule_internal_registry(facts: Facts) -> AutoFillResult | None:
    """R7 是否仅从内部软件资产库下载引用。"""
    if facts.external_registry_only is None:
        return None
    if facts.external_registry_only:
        return AutoFillResult(Verdict.NON_CONFORM, "依赖直接由外部源解析，未收口到内部资产库",
                              evidence_json=(_evidence("FACT", key="external_registry_only", value=True),))
    return AutoFillResult(Verdict.CONFORM, "依赖来自内部资产库",
                          evidence_json=(_evidence("FACT", key="external_registry_only", value=False),))


def _rule_license_remediation(facts: Facts) -> AutoFillResult | None:
    """R8 是否对缺少许可证信息的情况及时整改。"""
    if facts.license_total <= 0:
        return None
    if facts.license_undeclared > 0:
        return AutoFillResult(
            Verdict.PARTIAL,
            f"已识别 {facts.license_undeclared} 个组件未声明许可证，但尚无整改闭环记录",
            evidence_json=(_license_evidence(facts),),
        )
    return AutoFillResult(Verdict.CONFORM, "未发现缺少许可证信息的组件",
                          evidence_json=(_license_evidence(facts),))


def _rule_alternative_analysis(facts: Facts) -> AutoFillResult | None:
    """R9 是否掌握替代品、防范停更断供。"""
    if facts.has_alternative_analysis is None:
        return None
    if facts.has_alternative_analysis:
        return AutoFillResult(Verdict.CONFORM, "已提供替代品与停更/断供分析",
                              evidence_json=(_evidence("FACT", key="has_alternative_analysis",
                                                       value=True),))
    return AutoFillResult(Verdict.NON_CONFORM, "未做替代品与停更/断供分析",
                          evidence_json=(_evidence("FACT", key="has_alternative_analysis",
                                                   value=False),))


def _rule_source_audit(facts: Facts) -> AutoFillResult | None:
    """R10 是否以工具+人工方式开展源代码审计并形成报告。"""
    if facts.audit_report_present is None:
        return None
    if facts.audit_report_present:
        return AutoFillResult(Verdict.CONFORM, "已提供源代码审计报告",
                              evidence_json=(_evidence("AUDIT_REPORT", present=True),))
    suffix = f"；工具侧检出 {facts.sast_findings} 条代码类问题" if facts.sast_findings else ""
    return AutoFillResult(Verdict.NON_CONFORM, f"未提供源代码审计报告{suffix}",
                          evidence_json=(_evidence("AUDIT_REPORT", present=False,
                                                   sastFindings=facts.sast_findings),))


def _rule_container_baseline(facts: Facts) -> AutoFillResult | None:
    """R11 交付是否采用安全部署与配置（含安全配置基线）。"""
    has_root = facts.container_runs_as_root
    has_baseline = facts.config_baseline_present
    if has_root is None and has_baseline is None:
        return None
    problems: list[str] = []
    if has_root:
        problems.append("容器以 root 运行")
    if has_baseline is False:
        problems.append("未提供安全配置基线")
    if not problems:
        return AutoFillResult(Verdict.CONFORM, "容器非 root 运行，且已提供安全配置基线",
                              evidence_json=(_evidence("FACT", key="container_runs_as_root", value=has_root),
                                             _evidence("FACT", key="config_baseline_present",
                                                       value=has_baseline)))
    if has_baseline is None and has_root:
        return AutoFillResult(Verdict.NON_CONFORM, "；".join(problems),
                              evidence_json=(_evidence("FACT", key="container_runs_as_root", value=has_root),
                                             _evidence("FACT", key="config_baseline_present",
                                                       value=has_baseline)))
    return AutoFillResult(Verdict.PARTIAL, "；".join(problems),
                          evidence_json=(_evidence("FACT", key="container_runs_as_root", value=has_root),
                                         _evidence("FACT", key="config_baseline_present",
                                                   value=has_baseline)))


def _rule_license_conflict(facts: Facts) -> AutoFillResult | None:
    """R12 是否掌握并处理许可证冲突。"""
    if facts.license_total <= 0:
        return None
    if facts.license_deny > 0:
        return AutoFillResult(Verdict.NON_CONFORM, f"存在 {facts.license_deny} 项 DENY 冲突",
                              evidence_json=(_license_evidence(facts),))
    return AutoFillResult(Verdict.CONFORM, "许可证策略判定未发现冲突",
                          evidence_json=(_license_evidence(facts),))


#: 规则注册表：条款通过 ``auto_rule`` 绑定到这里的某个规则码
RULES: dict[str, AutoFillRule] = {
    rule.code: rule
    for rule in (
        AutoFillRule("R1", "中危以上漏洞", "是否含中危以上安全漏洞", _rule_above_medium),
        AutoFillRule("R2", "高危/停止维护组件", "是否使用高风险或停更组件", _rule_eol_component),
        AutoFillRule("R3", "成分分析与依赖掌握", "是否开展成分分析、掌握依赖关系", _rule_sca_capability),
        AutoFillRule("R4", "许可证完整规范", "制品许可证信息是否完整规范", _rule_license_compliance),
        AutoFillRule("R5", "组件清单与报告", "是否检测第三方组件并形成清单", _rule_component_inventory),
        AutoFillRule("R6", "资产库收录", "是否收录至软件资产库", _rule_asset_registry),
        AutoFillRule("R7", "内部资产库引用", "是否仅从内部资产库引用", _rule_internal_registry),
        AutoFillRule("R8", "许可证缺失整改", "是否整改许可证信息缺失", _rule_license_remediation),
        AutoFillRule("R9", "替代品与停更分析", "是否掌握替代品、防范断供", _rule_alternative_analysis),
        AutoFillRule("R10", "源代码审计报告", "是否工具+人工审计并出报告", _rule_source_audit),
        AutoFillRule("R11", "部署安全配置", "是否安全部署并提供配置基线", _rule_container_baseline),
        AutoFillRule("R12", "许可证冲突处理", "是否掌握许可证冲突", _rule_license_conflict),
    )
}


def is_autofillable(item: ChecklistItem) -> bool:
    """该条款是否可由机器预填。

    制度类条款不绑定 ``auto_rule``，因此永远返回 ``False`` ——
    这是"机器不替客户判定有没有制度"红线的实现点。
    """
    return bool(item.auto_rule) and item.auto_rule in RULES


def rule_catalog() -> list[dict[str, str]]:
    """规则目录（供界面展示与导入时绑定核对）。"""
    return [
        {"code": rule.code, "title": rule.title, "item_hint": rule.item_hint}
        for rule in RULES.values()
    ]


def evaluate_item(item: ChecklistItem, facts: Facts) -> AutoFillResult | None:
    """对单条条款执行其绑定规则；无绑定或规则不适用时返回 ``None``。"""
    if not is_autofillable(item):
        return None
    rule = RULES[item.auto_rule]
    try:
        return rule.evaluate(facts)
    except Exception:  # noqa: BLE001 — 单条规则异常不应中断整批回填
        logger.exception("自动回填规则执行失败: item=%s rule=%s", item.item_id, rule.code)
        return None


def apply_autofill(
    items: list[ChecklistItem],
    facts: Facts,
    responses: dict[str, ItemResponse] | None = None,
) -> dict[str, ItemResponse]:
    """对一批条款执行自动回填，返回 ``item_id -> ItemResponse``（仅含机器判定）。

    已有应答对象时在其上就地写入机器判定字段（保留人工填写内容），
    没有则新建只带机器判定的应答对象。

    Args:
        items: 条款列表
        facts: 技术事实快照
        responses: 既有应答（人工填写结果），可为 ``None``

    Returns:
        ``item_id -> ItemResponse``，只包含回填成功的条款
    """
    target = responses if responses is not None else {}
    filled: dict[str, ItemResponse] = {}
    for item in items:
        result = evaluate_item(item, facts)
        if result is None:
            continue
        response = target.get(item.item_id)
        if response is None:
            response = ItemResponse(item_id=item.item_id)
            target[item.item_id] = response
        response.machine_verdict = result.verdict
        response.machine_rule = item.auto_rule
        response.machine_evidence = result.evidence
        # 结构化证据与文本同源（都来自 AutoFillResult），一起带上：
        # 界面用它渲染可点链接，报告用文本，不会出现两套口径
        response.machine_evidence_json = [dict(row) for row in result.evidence_json]
        filled[item.item_id] = response
    logger.info("自动回填完成：%d/%d 条（其余需人工判定）", len(filled), len(items))
    return filled
