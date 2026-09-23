"""检查表评估模块的数据模型。

本模块只承载**口径**，不做 IO：判定枚举、计分权重、条款/应答/事实/评分结果的结构定义。

三条口径不变量（与报告模板、映射清单保持一致，改动需同步三处）：
1. 判定枚举固定五个值：符合 / 部分符合 / 不符合 / 未评估 / 不适用；
2. 计分：符合=2、部分符合=1、不符合=0；**未评估与不适用不计入分母**；
3. 「未评估」表达的是"材料未提供、无法核验"，与「不符合」在数据层面必须分开——
   把前者写成后者等于替被评估方下结论（客户交付场景的红线）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    """条款判定。字符串值即报告中的呈现文本。"""

    CONFORM = "符合"
    PARTIAL = "部分符合"
    NON_CONFORM = "不符合"
    NOT_ASSESSED = "未评估"
    NOT_APPLICABLE = "不适用"


#: 报告里用于勾选的标记字符。取枚举值时先去掉这些标记再比“全等”——
#: 子串匹配会让 ``通过`` 命中 ``不通过``，也会漏掉 ``□ 通过 □ 不通过`` 这类“整行勾选”。
MARKS = "■□☑☐●○—–◐· "

#: 计分权重；未列出的判定（未评估 / 不适用）不计入分母
VERDICT_SCORE: dict[Verdict, int] = {
    Verdict.CONFORM: 2,
    Verdict.PARTIAL: 1,
    Verdict.NON_CONFORM: 0,
}

#: 判定严格程度（用于冲突时"取更严一方"）：数值越大越严
VERDICT_SEVERITY: dict[Verdict, int] = {
    Verdict.CONFORM: 0,
    Verdict.PARTIAL: 1,
    Verdict.NON_CONFORM: 2,
    # 未评估/不适用不参与严格度比较
}


class ConflictType(str, Enum):
    """人工判定与实测判定不一致的类型。"""

    #: 实测比人工严（人工符合/部分，实测不符合）——需要人工确认或显式豁免
    MACHINE_STRICTER = "实测更严"
    #: 人工比实测严（人工不符合，实测符合）——自评更保守，记录但不阻断
    MANUAL_STRICTER = "人工更严"


class Grade(str, Enum):
    """条款符合性等级（报告 T9 等级表）。"""

    EXCELLENT = "优秀"
    QUALIFIED = "合格"
    UNQUALIFIED = "不合格"
    NOT_RATED = "不予评级"


@dataclass(frozen=True)
class ChecklistItem:
    """检查表条款（模板导入后的结构化条款）。"""

    item_id: str
    """稳定标识（如 A2-3 / B1-7）。报告里的序号与去重键都用它。"""

    section: str
    """检查域（安全管理 / 供应关系管理 / 供应活动管理 / 约束与惩戒措施 / 技术防护）。"""

    l1: str
    """一级分类。"""

    l2: str = ""
    """二级分类；模板中以 '/' 占位时为空字符串。"""

    content: str = ""
    """条款文本（已按术语替换表去领域化，用于报告与填写界面）。"""

    content_raw: str = ""
    """条款原文（导入时的原始文本，保留用于追溯）。"""

    key_item: bool = False
    """是否为关键项【K】。仅标注关键程度，**不额外加权**。"""

    category: str = ""
    """检查类别：管理 / 技术 / 数据。"""

    module: str = ""
    """归属的报告模块（A1 / A2 / B3 / C2 ...），由导入映射决定。"""

    auto_rule: str = ""
    """绑定的自动回填规则码；为空表示只能人工判定（制度类条款默认如此）。"""


@dataclass(frozen=True)
class ChecklistSection:
    """分组树节点（对应 `checklist_section` 表：检查域 / 一级分类 / 二级分类）。

    ``path`` 是物化路径（``安全管理/供应链安全制度/主体管理责任``），同时是唯一键
    （DB 侧 ``uk_section_path (version_id, path)``）；``parent_path`` 为空表示根节点。
    ``item_count`` 是**子树**条款数（含子节点），界面上的“该域共 N 条”直接用它。
    """

    path: str
    name: str
    level: int
    parent_path: str = ""
    sort_order: int = 0
    item_count: int = 0


@dataclass
class ItemResponse:
    """单条条款的应答（人工填写 + 机器回填 + 冲突消解结果）。"""

    item_id: str
    manual_verdict: Verdict | None = None
    note: str = ""
    """情况说明（人工填写）。"""
    evidence: str = ""
    """证据简述（人工填写）。"""
    actor: str = ""
    updated_at: str = ""

    machine_verdict: Verdict | None = None
    machine_rule: str = ""
    machine_evidence: str = ""
    """给人看的理由文本（报告直接用它）。"""
    machine_evidence_json: list[dict[str, Any]] = field(default_factory=list)
    """结构化证据（设计 §3.2 的 ``machine_evidence_json``），供界面渲染可点链接。

    与 ``machine_evidence`` 由同一处规则一起产出（见 :class:`~.autofill.AutoFillResult`），
    因此不会出现"报告写 51 条、界面写 13 条"的两套口径。"""

    exempt: bool = False
    """是否经显式豁免（豁免后以人工判定为准）。豁免必须留痕且计入豁免率。"""
    exempt_by: str = ""

    # ── 以下为消解后的结果，由 scoring.resolve_response() 填充 ──
    effective_verdict: Verdict = Verdict.NOT_ASSESSED
    conflict: ConflictType | None = None


def resolve_response(response: ItemResponse) -> ItemResponse:
    """消解单条应答：**取更严一方**为有效判定，并标记冲突类型。

    为什么取更严而不是简单"实测优先"：实测与人工都有信息量，取更严既不放过实测
    发现的问题，也不推翻人工更保守的判断；代价是可能出现"人工更严"，此时只记录
    冲突不阻断，供复核者判断。

    豁免（exempt=True）是唯一出口：豁免后以人工判定为准，并在报告中并列展示。
    """
    manual = response.manual_verdict
    machine = response.machine_verdict

    if response.exempt and manual is not None:
        response.effective_verdict = manual
        response.conflict = None
        return response

    if manual is None and machine is None:
        response.effective_verdict = Verdict.NOT_ASSESSED
        response.conflict = None
        return response
    if machine is None:
        response.effective_verdict = manual or Verdict.NOT_ASSESSED
        response.conflict = None
        return response
    if manual is None:
        response.effective_verdict = machine
        response.conflict = None
        return response

    manual_sev = VERDICT_SEVERITY.get(manual)
    machine_sev = VERDICT_SEVERITY.get(machine)
    if manual_sev is None or machine_sev is None:
        # 任一方是未评估/不适用 → 交给有实质判定的一方，不算冲突
        response.effective_verdict = manual if manual_sev is not None else machine
        response.conflict = None
        return response

    if machine_sev > manual_sev:
        response.effective_verdict = machine
        response.conflict = ConflictType.MACHINE_STRICTER
    elif manual_sev > machine_sev:
        response.effective_verdict = manual
        response.conflict = ConflictType.MANUAL_STRICTER
    else:
        response.effective_verdict = manual
        response.conflict = None
    return response


@dataclass
class Facts:
    """技术事实快照（一次评估作业绑定的扫描结果的聚合视图）。

    全部字段都是"平台里数得出来的数"，不做推断；取不到就留 ``None``——
    ``None`` 表示"没有这项数据"，与 0 是两件事（0 是"查了，没有"）。
    """

    findings_by_severity: dict[str, int] = field(default_factory=dict)
    finding_total: int = 0
    fix_version_available: int = 0
    components_total: int = 0
    components_with_vulns: int = 0
    sbom_count: int = 0
    topology_nodes: int = 0
    topology_edges: int = 0
    license_total: int = 0
    license_allow: int = 0
    license_review: int = 0
    license_deny: int = 0
    license_undeclared: int = 0
    asset_count: int = 0
    sast_findings: int = 0
    secret_findings: int = 0
    scans_total: int = 0
    scans_completed: int = 0
    eol_components: tuple[str, ...] = ()
    scan_task_id: int | None = None

    #: 以下三项平台无法自动判定，需由评估人确认；None = 未知（不预填）
    external_registry_only: bool | None = None
    has_alternative_analysis: bool | None = None
    audit_report_present: bool | None = None
    config_baseline_present: bool | None = None
    container_runs_as_root: bool | None = None

    @property
    def above_medium(self) -> int:
        """中危及以上发现数（critical + high + medium）。"""
        return sum(self.findings_by_severity.get(level, 0)
                   for level in ("critical", "high", "medium"))

    @property
    def above_medium_ratio(self) -> float:
        """中危及以上占比；无发现时返回 0.0。"""
        if self.finding_total <= 0:
            return 0.0
        return round(self.above_medium / self.finding_total, 4)

    def severity(self, level: str) -> int:
        """读取某一严重级别的发现数（缺失按 0）。"""
        return self.findings_by_severity.get(level.lower(), 0)


@dataclass
class ModuleScore:
    """一个模块（或合计）的得分。``rate`` 为 ``None`` 表示分母为 0（全部未评估）。"""

    name: str
    earned: int = 0
    full: int = 0
    judged: int = 0
    total: int = 0

    @property
    def rate(self) -> float | None:
        if self.full <= 0:
            return None
        return round(self.earned / self.full * 100, 1)

    @property
    def rate_text(self) -> str:
        """报告里直接可用的文本，例如 ``50.0%（可判 3/5 项）``。"""
        if self.rate is None:
            return f"未评估（0/{self.total} 项）"
        return f"{self.rate}%（可判 {self.judged}/{self.total} 项）"


@dataclass
class GateResult:
    """准入否决门结果。"""

    no: int
    item: str
    result: str
    """通过 / 不通过 / 部分通过 / 未评估。"""
    detail: str = ""


@dataclass
class ScoreSummary:
    """合成结果：报告第三章/第四章/第五章/第十章直接消费本结构。"""

    modules: list[ModuleScore] = field(default_factory=list)
    groups: dict[str, ModuleScore] = field(default_factory=dict)
    overall: ModuleScore = field(default_factory=lambda: ModuleScore(name="合计"))
    counts: dict[str, int] = field(default_factory=dict)
    coverage: float = 0.0
    conflicts: list[str] = field(default_factory=list)
    exemptions: list[str] = field(default_factory=list)
    missing_materials: list[dict[str, Any]] = field(default_factory=list)
    gates: list[GateResult] = field(default_factory=list)
    veto_passed: bool = False
    grade: Grade = Grade.NOT_RATED
    grade_reason: str = ""
    conclusion: str = "不予评级"

    @property
    def gate_summary(self) -> str:
        """否决门综合判定文本。"""
        if self.veto_passed:
            return "■ 通过（7 项全部通过）"
        return "■ 不通过（7 项未全部通过）"

    @property
    def exemption_ratio(self) -> float:
        """豁免率 = 豁免条款数 / 已判定条款数。"""
        judged = sum(module.judged for module in self.modules)
        if judged <= 0:
            return 0.0
        return round(len(self.exemptions) / judged, 4)
