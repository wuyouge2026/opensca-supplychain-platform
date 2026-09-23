"""按映射清单渲染报告（docxtpl）。

分工：**模板负责版式，映射清单负责绑定，本模块负责把引擎结果拼成渲染上下文**。
渲染前强制做清单与枚举校验——需求里最难发现的一类错误是"缺数据却渲染出一份空报告"，
所以默认策略是**校验不通过就不产出报告**（``strict=True``），而不是产出一份看着正常、
实则大面积空白的 docx。
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from .manifest import (
    load_manifest,
    resolve_template_path,
    validate_context,
    validate_manifest,
)
from .models import (
    ChecklistItem,
    Facts,
    ItemResponse,
    ModuleScore,
    ScoreSummary,
    Verdict,
)
from .scoring import MODULE_NAME, MODULE_ORDER

logger = logging.getLogger(__name__)

#: 判定 → 报告呈现文本（单一来源，避免各处自己拼）
VERDICT_LABEL: dict[Verdict, str] = {
    Verdict.CONFORM: "■ 符合",
    Verdict.PARTIAL: "◐ 部分符合",
    Verdict.NON_CONFORM: "■ 不符合",
    Verdict.NOT_ASSESSED: "— 未评估",
    Verdict.NOT_APPLICABLE: "— 不适用",
}

#: 报告模块 → 模板里的条款循环键
MODULE_TABLE: dict[str, str] = {
    "A1": "t10_rows", "A2": "t11_rows", "A3": "t12_rows", "A4": "t13_rows",
    "B1": "t15_rows", "B2": "t16_rows", "B3": "t17_rows", "B4": "t18_rows", "B5": "t19_rows",
    "C1": "t21_rows", "C2": "t22_rows", "C3": "t23_rows", "C4": "t24_rows", "C5": "t25_rows",
}

#: 大模块 → 小计表循环键
GROUP_TABLE: dict[str, str] = {"A": "t14_rows", "B": "t20_rows", "C": "t26_rows"}

#: 默认的规则阈值（与映射清单 rules 段一致；清单提供时以清单为准）
DEFAULT_PARAMS: dict[str, str] = {
    "报告编号": "SSR-XXXX",
    "评估对象": "",
    "评估主体": "",
    "评估方": "",
    "报告密级": "□ 内部公开 □ 受控 □ 保密",
    "版本": "v1.0",
    "评估日期": "",
}


def verdict_label(verdict: Verdict) -> str:
    """判定 → 报告呈现文本。"""
    return VERDICT_LABEL.get(verdict, verdict.value)


def _score_text(response: ItemResponse | None) -> str:
    """条款得分列：已判定给 x/2，未判定给 "—"。"""
    if response is None:
        return "—"
    value = {Verdict.CONFORM: 2, Verdict.PARTIAL: 1, Verdict.NON_CONFORM: 0}.get(
        response.effective_verdict
    )
    return "—" if value is None else f"{value}/2"


def _evidence_text(response: ItemResponse | None) -> str:
    """证据列：冲突时把实测与人工判定并列写出来（报告里必须能看到冲突）。"""
    if response is None:
        return "—"
    parts: list[str] = []
    if response.conflict is not None:
        machine = verdict_label(response.machine_verdict) if response.machine_verdict else "—"
        manual = verdict_label(response.manual_verdict) if response.manual_verdict else "—"
        parts.append(f"实测结论 {machine}，人工判定 {manual}，二者冲突，以更严者为准，已提请复核")
    if response.machine_evidence:
        parts.append(f"实测：{response.machine_evidence}")
    if response.evidence:
        parts.append(response.evidence)
    elif response.note:
        parts.append(response.note)
    if response.exempt:
        parts.append(f"已豁免（{response.exempt_by or '未署名'}），以人工判定为准")
    return "；".join(parts) if parts else "—"


def _module_rows(
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
) -> dict[str, list[dict[str, Any]]]:
    """把条款按模块拆成模板要的行循环数据。"""
    grouped: dict[str, list[ChecklistItem]] = {}
    for item in items:
        grouped.setdefault(item.module or item.item_id.split("-", 1)[0], []).append(item)

    rows: dict[str, list[dict[str, Any]]] = {}
    for module, table_key in MODULE_TABLE.items():
        module_items = grouped.get(module) or []
        module_items.sort(key=lambda item: item.item_id)
        rows[table_key] = [
            {
                "i": item.item_id,
                "clause": item.content,
                "key": "K" if item.key_item else "",
                "verdict": verdict_label(response.effective_verdict if response
                                         else Verdict.NOT_ASSESSED),
                "score": _score_text(response),
                "evidence": _evidence_text(response),
            }
            for item in module_items
            for response in (responses.get(item.item_id),)
        ]
    return rows


def _subtotal_rows(summary: ScoreSummary) -> tuple[dict[str, dict[str, str]], dict[str, list[dict[str, str]]]]:
    """返回 (14 条子模块小计字段, 3 张大模块小计表的行数据)。

    为什么要拆成两个字典：两者去往不同的上下文位置——小计字段挂在 ``sub`` 下
    （模板写作 ``{{ sub.a1.got }}``），大模块小计表是顶层行循环
    （``{%tr for s in t14_rows %}``）。混在一个字典里由调用方统一 merge，会把
    ``t14_rows`` 塞进 ``sub``，渲染时报"缺少根键"。
    """
    fields: dict[str, dict[str, str]] = {}
    tables: dict[str, list[dict[str, str]]] = {}
    for module in MODULE_ORDER:
        bucket = next((item for item in summary.modules if item.name == module), None)
        # 14 条小计必须**恒存在**：模板里是固定 14 行，缺一条就会渲染失败
        # （模块下没有条款时应显示"未评估"，而不是让整份报告渲染不出来）。
        if bucket is None:
            bucket = ModuleScore(name=module)
        fields[module.lower()] = {
            "got": str(bucket.earned) if bucket.full else "—",
            "full": str(bucket.full) if bucket.full else "—",
            "rate": bucket.rate_text,
        }
    for key, group in summary.groups.items():
        table_key = GROUP_TABLE.get(key)
        if not table_key:
            continue
        entries: list[dict[str, str]] = []
        for module in MODULE_ORDER:
            if not module.startswith(key):
                continue
            bucket = next((item for item in summary.modules if item.name == module), None)
            # 与小计行同理：大模块小计表也按固定模块清单输出，缺模块显示"未评估"，
            # 避免"某模块无条款 → 表里凭空少一行"造成报告结构随数据漂移。
            if bucket is None:
                bucket = ModuleScore(name=module)
            entries.append({
                "name": MODULE_NAME.get(module, module),
                "got": str(bucket.earned) if bucket.full else "—",
                "full": str(bucket.full) if bucket.full else "—",
                "rate": bucket.rate_text,
            })
        entries.append({
            "name": f"{key} 模块合计",
            "got": str(group.earned) if group.full else "—",
            "full": str(group.full) if group.full else "—",
            "rate": group.rate_text,
        })
        tables[table_key] = entries
    return fields, tables


def _gate_counts(summary: ScoreSummary) -> str:
    """否决门逐档计数文本（T0 速览与报告正文共用）。"""
    counter: dict[str, int] = {}
    for gate in summary.gates:
        counter[gate.result] = counter.get(gate.result, 0) + 1
    order = ["通过", "不通过", "部分通过", "未评估"]
    parts = [f"{name} {counter[name]}" for name in order if counter.get(name)]
    return " / ".join(parts)


def _conclusion_cells(summary: ScoreSummary) -> dict[str, str]:
    """10.1 三档结论：有且仅有一个 ■（否则报告自相矛盾）。"""
    attain = "□ 达标 — 不存在此结论条件"
    basic = "□ 基本达标 — 不存在此结论条件"
    fail = "□ 不达标 — 不存在此结论条件"
    if summary.conclusion == "达标":
        attain = f"■ 达标 — {summary.grade_reason}"
    elif summary.conclusion == "基本达标":
        basic = f"■ 基本达标 — {summary.grade_reason}"
    elif summary.conclusion == "不达标":
        fail = f"■ 不达标 — {summary.grade_reason}"
    else:
        basic = f"□ 基本达标 — 不予评级：{summary.grade_reason}"
    return {"attain": attain, "basic": basic, "fail": fail}


def build_context(
    *,
    report: dict[str, str],
    items: list[ChecklistItem],
    responses: dict[str, ItemResponse],
    summary: ScoreSummary,
    facts: Facts,
    blocks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """把引擎结果拼成渲染上下文（键名与映射清单一致）。

    ``blocks`` 用于传入无法从引擎推导的内容（第二章概况、漏洞清单、风险与处置、证据清单等）；
    它会**最后**合并，因此调用方可以覆盖任何一项。

    Args:
        report: 封面字段（no/target/owner/assessor/class/version/date）
        items: 条款
        responses: 已消解的应答
        summary: 评分摘要
        facts: 技术事实快照
        blocks: 其余章节数据（可选）

    Returns:
        可直接交给 docxtpl 的上下文
    """
    overall = summary.overall
    rate_text = f"{overall.rate}%" if overall.rate is not None else "—"
    gate_counts = _gate_counts(summary)
    context: dict[str, Any] = {
        "report": report,
        "sub": {},
        "cmt": {"a": {"strong": "", "weak": ""}, "b": {"strong": "", "weak": ""},
                "c": {"strong": "", "weak": ""}},
        "t0": {
            "clause_score": (f"{rate_text}（{overall.earned} 分 / {overall.full} 分；"
                             f"已判定 {overall.judged}/{overall.total} 项）等级：{summary.grade.value}"),
            "opensource_score": "不予计算（存在未采集项）",
            "veto": f"{summary.gate_summary}（7 项：{gate_counts}）",
            "risk_matrix": "■ 存在安全隐患",
            "cycle": "— 未评估",
            "maturity": "未评估",
            "conclusion": f"■ {summary.conclusion}",
        },
        "veto": {"summary": f"{summary.gate_summary}（7 项：{gate_counts}）"},
        "veto_gates": [
            {"no": str(gate.no), "item": gate.item, "result": f"■ {gate.result}",
             "detail": gate.detail}
            for gate in summary.gates
        ],
        "t27_rows": [
            {
                "dim": ("组织管理（A）" if module.name.startswith("A")
                        else "供应活动（B）" if module.name.startswith("B")
                        else "技术能力（C）"),
                "module": MODULE_NAME.get(module.name, module.name),
                "got": str(module.earned) if module.full else "—",
                "full": str(module.full) if module.full else "—",
                "rate": module.rate_text,
            }
            for module in summary.modules
        ],
        "c5_indicators": [],
        "c5_groups": [],
    }
    context["t27_rows"].append({
        "dim": "合计（已判定项）",
        "module": f"A+B+C 模块中可判定的 {overall.judged} 项",
        "got": str(overall.earned),
        "full": str(overall.full),
        "rate": overall.rate_text,
    })
    sub_fields, group_tables = _subtotal_rows(summary)
    context["sub"].update(sub_fields)
    context.update(group_tables)
    context.update(_module_rows(items, responses))

    # 材料缺口按检查域汇总，供 3.1 与实际使用
    gaps: dict[str, int] = {}
    for row in summary.missing_materials:
        section = str(row.get("section") or "未分类")
        gaps[section] = gaps.get(section, 0) + 1
    context["s1"] = {"purpose": "", "coverage": ""}
    context["s3"] = {
        "basis": "",
        "scoring": ("计分与权重：每条条款满分 2 分（符合 2 / 部分符合 1 / 不符合 0）；"
                    "【K】仅标注关键程度，未额外加权；未评估与不适用不计入分母。"
                    f"本次覆盖率 {summary.coverage:.1%}（已判定 {overall.judged}/{overall.total} 项），"
                    f"待补材料 {len(summary.missing_materials)} 项：" + "、".join(
                        f"{name} {count} 项" for name, count in sorted(gaps.items())) if gaps else ""),
    }
    context["cycle"] = {"rate": "— 未评估"}
    context["maturity"] = {"overall": "未评估"}
    context["concl"] = _conclusion_cells(summary)
    context["concl"]["priority"] = ""

    if blocks:
        for key, value in blocks.items():
            if isinstance(value, dict) and isinstance(context.get(key), dict):
                context[key].update(value)
            else:
                context[key] = value
    return context


def apply_params(context: dict[str, Any], params: dict[str, Any] | None) -> dict[str, Any]:
    """把报告参数（编号/密级/日期/签署栏）灌入上下文。

    签署栏按客户填：参数里没有的角色行不出现在报告里，模板本身不含任何真实人名。
    """
    if not params:
        return context
    merged = dict(DEFAULT_PARAMS)
    merged.update({key: str(value) for key, value in params.items()
                   if key in DEFAULT_PARAMS and value not in (None, "")})
    report = dict(context.get("report") or {})
    mapping = {
        "no": "报告编号", "target": "评估对象", "owner": "评估主体", "assessor": "评估方",
        "class": "报告密级", "version": "版本", "date": "评估日期",
    }
    for key, label in mapping.items():
        value = merged.get(label)
        if value:
            report[key] = value
    context["report"] = report

    signers = params.get("签署栏") or {}
    if isinstance(signers, dict) and signers:
        rows = []
        for role, item in signers.items():
            if not isinstance(item, dict):
                continue
            rows.append({
                "role": role,
                "name": str(item.get("姓名", "") or ""),
                "duty": str(item.get("职务", "") or ""),
                "sign": str(item.get("签名", "") or ""),
                "date": str(item.get("日期", "") or ""),
            })
        if rows:
            context["signers"] = rows
    return context


class ChecklistReportRenderer:
    """按映射清单渲染检查表报告。"""

    def __init__(
        self,
        template: str | Path | None = None,
        manifest: str | Path | None = None,
    ) -> None:
        self.manifest = load_manifest(manifest)
        self.template_path = resolve_template_path(self.manifest, template)
        self.manifest_problems = validate_manifest(self.manifest)

    def validate(self, context: dict[str, Any], *, strict: bool = True) -> list[str]:
        """渲染前校验；返回问题列表（空 = 通过）。"""
        problems = list(self.manifest_problems)
        if not self.template_path.exists():
            problems.append(f"模板文件不存在: {self.template_path}")
        problems.extend(validate_context(self.manifest, context, strict=strict))
        return problems

    def render(
        self,
        context: dict[str, Any],
        output: str | Path,
        *,
        params: dict[str, Any] | None = None,
        strict: bool = True,
    ) -> Path:
        """渲染报告。

        Args:
            context: 渲染上下文（见 :func:`build_context`）
            output: 输出 docx 路径
            params: 报告参数（编号/密级/日期/签署栏）
            strict: 为 ``True`` 时校验不通过直接抛错，**不产出**报告

        Returns:
            输出文件路径

        Raises:
            ValueError: 校验不通过（strict=True）或 docxtpl 不可用
        """
        prepared = apply_params(context, params)
        problems = self.validate(prepared, strict=strict)
        if problems:
            if strict:
                detail = "；".join(problems[:8])
                raise ValueError(f"渲染前校验未通过（{len(problems)} 项）：{detail}")
            for problem in problems:
                logger.warning("渲染前校验告警: %s", problem)

        docx_template = _load_docxtpl()
        document = docx_template(str(self.template_path))
        document.render(prepared, autoescape=True)
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        document.save(str(target))
        logger.info("检查表报告已渲染: %s", target)
        return target


def _load_docxtpl():  # type: ignore[no-untyped-def]
    """延迟导入 docxtpl（渲染是可选能力，未安装时给出可读错误）。"""
    try:
        from docxtpl import DocxTemplate
    except ImportError as exc:  # pragma: no cover - 依赖缺失路径
        raise ValueError(
            "缺少 docxtpl 依赖，无法渲染报告：pip install docxtpl"
        ) from exc
    return DocxTemplate


def module_score_of(summary: ScoreSummary, module: str) -> ModuleScore | None:
    """按模块名取子模块得分（供调用方拼报告正文用）。"""
    return next((item for item in summary.modules if item.name == module), None)
