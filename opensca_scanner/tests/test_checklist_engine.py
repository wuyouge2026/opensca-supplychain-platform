"""检查表引擎测试：计分口径、冲突消解、材料缺口、否决门、成熟度、自动回填。

这些用例锁定的是**口径**（不是实现细节）：改动 models/scoring/autofill 时若破坏口径，
这里必须红。口径来源：设计文档 §6 与《checklist_template.map.yaml》的 rules 段。
"""

from __future__ import annotations

from opensca_scanner.core.checklist import (
    DEFAULT_THRESHOLDS,
    ChecklistItem,
    Facts,
    Grade,
    ItemResponse,
    Verdict,
    apply_autofill,
    collect_missing_materials,
    conclusion_of,
    evaluate_gates,
    evaluate_maturity,
    grade_of,
    is_autofillable,
    resolve_response,
    summarize,
)


def make_item(item_id: str, module: str, *, auto_rule: str = "", section: str = "安全管理",
              key_item: bool = False) -> ChecklistItem:
    return ChecklistItem(
        item_id=item_id,
        section=section,
        l1="测试分类",
        content=f"条款 {item_id}",
        key_item=key_item,
        module=module,
        auto_rule=auto_rule,
    )


def respond(item_id: str, manual: Verdict | None, machine: Verdict | None = None,
            *, exempt: bool = False) -> ItemResponse:
    response = ItemResponse(item_id=item_id, manual_verdict=manual, machine_verdict=machine,
                            exempt=exempt)
    return resolve_response(response)


def passing_facts() -> Facts:
    """能通过全部 7 项否决门的最小事实集。

    只验证评分口径的用例用它，避免"否决门未通过 → 结论一律不达标"这条硬规则
    盖掉正在断言的东西。
    """
    return Facts(
        scans_completed=1, components_total=1, asset_count=1,
        finding_total=1, findings_by_severity={"low": 1},
        license_total=1, license_allow=1, sbom_count=1, topology_nodes=1,
        external_registry_only=False, has_alternative_analysis=True,
    )

# ── 计分与分母 ────────────────────────────────────────────────

def test_计分_符合部分不符合分别记2_1_0() -> None:
    items = [make_item("A1-1", "A1"), make_item("A1-2", "A1"), make_item("A1-3", "A1")]
    responses = {
        "A1-1": respond("A1-1", Verdict.CONFORM),
        "A1-2": respond("A1-2", Verdict.PARTIAL),
        "A1-3": respond("A1-3", Verdict.NON_CONFORM),
    }
    summary = summarize(items, responses, Facts(scans_completed=1))
    module = summary.modules[0]
    assert (module.earned, module.full) == (3, 6)
    assert module.rate == 50.0


def test_未评估与不适用都不计入分母() -> None:
    items = [make_item("A1-1", "A1"), make_item("A1-2", "A1"), make_item("A1-3", "A1")]
    responses = {
        "A1-1": respond("A1-1", Verdict.CONFORM),
        "A1-2": respond("A1-2", Verdict.NOT_ASSESSED),
        "A1-3": respond("A1-3", Verdict.NOT_APPLICABLE),
    }
    summary = summarize(items, responses, Facts(scans_completed=1))
    module = summary.modules[0]
    assert module.full == 2, "只有 1 条可判，分母应为 2 分"
    assert module.judged == 1
    assert module.total == 3
    assert module.rate == 100.0
    assert "可判 1/3 项" in module.rate_text


def test_全部未评估时不得分率且文本为未评估() -> None:
    items = [make_item("A1-1", "A1"), make_item("A1-2", "A1")]
    responses = {"A1-1": respond("A1-1", None), "A1-2": respond("A1-2", None)}
    summary = summarize(items, responses, Facts())
    module = summary.modules[0]
    assert module.rate is None
    assert module.rate_text == "未评估（0/2 项）"


# ── 冲突消解：取更严一方 ───────────────────────────────────────

def test_冲突_实测更严时以实测为准并标记() -> None:
    response = respond("A1-1", Verdict.CONFORM, Verdict.NON_CONFORM)
    assert response.effective_verdict is Verdict.NON_CONFORM
    assert response.conflict is not None
    assert response.conflict.value == "实测更严"


def test_冲突_人工更严时保留人工判定() -> None:
    response = respond("A1-1", Verdict.NON_CONFORM, Verdict.CONFORM)
    assert response.effective_verdict is Verdict.NON_CONFORM
    assert response.conflict is not None
    assert response.conflict.value == "人工更严"


def test_冲突_一方未评估时不算冲突() -> None:
    response = respond("A1-1", Verdict.PARTIAL, None)
    assert response.effective_verdict is Verdict.PARTIAL
    assert response.conflict is None


def test_豁免后以人工判定为准且不再算冲突() -> None:
    response = respond("A1-1", Verdict.CONFORM, Verdict.NON_CONFORM, exempt=True)
    assert response.effective_verdict is Verdict.CONFORM
    assert response.conflict is None


# ── 未评估 ≠ 不符合 ────────────────────────────────────────────

def test_材料缺口只收未评估_不符合不进清单() -> None:
    items = [make_item("A1-1", "A1"), make_item("A1-2", "A1")]
    responses = {
        "A1-1": respond("A1-1", Verdict.NOT_ASSESSED),
        "A1-2": respond("A1-2", Verdict.NON_CONFORM),
    }
    pending = collect_missing_materials(items, responses)
    assert [row["item_id"] for row in pending] == ["A1-1"]
    summary = summarize(items, responses, Facts(scans_completed=1))
    assert len(summary.missing_materials) == 1


# ── 覆盖率与等级 ───────────────────────────────────────────────

def test_覆盖率不足时不予评级() -> None:
    items = [make_item(f"A1-{i}", "A1") for i in range(1, 11)]
    responses = {item.item_id: respond(item.item_id, Verdict.CONFORM) for item in items[:2]}
    summary = summarize(items, responses, passing_facts())
    assert summary.coverage == 0.2
    assert summary.grade is Grade.NOT_RATED
    assert summary.conclusion == "不予评级"


def test_覆盖率达标时按得分率分档() -> None:
    items = [make_item(f"A1-{i}", "A1") for i in range(1, 11)]
    responses = {item.item_id: respond(item.item_id, Verdict.CONFORM) for item in items}
    summary = summarize(items, responses, Facts(scans_completed=1))
    assert summary.coverage == 1.0
    assert summary.grade is Grade.EXCELLENT

    responses = {item.item_id: respond(item.item_id, Verdict.CONFORM) for item in items[:7]}
    responses.update({item.item_id: respond(item.item_id, Verdict.PARTIAL) for item in items[7:]})
    summary = summarize(items, responses, passing_facts())
    assert summary.overall.rate == 85.0
    assert summary.grade is Grade.QUALIFIED

    responses = {item.item_id: respond(item.item_id, Verdict.NON_CONFORM) for item in items}
    summary = summarize(items, responses, passing_facts())
    assert summary.grade is Grade.UNQUALIFIED
    assert summary.conclusion == "不达标"


def test_等级阈值取自可配置项() -> None:
    items = [make_item("A1-1", "A1")]
    responses = {"A1-1": respond("A1-1", Verdict.PARTIAL)}
    thresholds = dict(DEFAULT_THRESHOLDS)
    thresholds["grade_bands"] = {"excellent_min": 60.0, "qualified_min": 40.0}
    grade, _reason = grade_of(summarize(items, responses, Facts()).overall, 1.0, thresholds)
    assert grade is Grade.QUALIFIED


# ── 结论：否决门与豁免率的硬约束 ───────────────────────────────

def test_否决门不过则一律不达标() -> None:
    assert conclusion_of(Grade.EXCELLENT, veto_passed=False, exemption_ratio=0.0) == "不达标"


def test_豁免率超阈值不得判达标() -> None:
    assert conclusion_of(Grade.EXCELLENT, veto_passed=True,
                         exemption_ratio=0.5) == "不予评级"
    assert conclusion_of(Grade.EXCELLENT, veto_passed=True, exemption_ratio=0.1) == "达标"


# ── 否决门 ────────────────────────────────────────────────────

def test_否决门恒为7项且无数据时记未评估() -> None:
    gates = evaluate_gates(Facts())
    assert len(gates) == 7
    assert {gate.result for gate in gates} == {"未评估"}


def test_否决门_中危以上与许可证冲突会导致不过() -> None:
    facts = Facts(
        scans_completed=1,
        components_total=3,
        finding_total=10,
        findings_by_severity={"critical": 1, "high": 2, "medium": 3, "low": 4},
        license_total=3,
        license_deny=1,
        asset_count=3,
    )
    gates = evaluate_gates(facts)
    assert gates[0].result == "不通过"
    assert gates[1].result == "不通过"
    assert not all(gate.result == "通过" for gate in gates)


def test_否决门_资产少于组件时部分通过() -> None:
    facts = Facts(scans_completed=1, components_total=5, asset_count=2)
    assert evaluate_gates(facts)[4].result == "部分通过"


# ── 成熟度：木桶取最低 ─────────────────────────────────────────

def test_成熟度_存在未评估检查域时无法定级() -> None:
    items = [make_item("A1-1", "A1", section="安全管理"),
             make_item("B1-1", "B1", section="供应关系管理")]
    responses = {"A1-1": respond("A1-1", Verdict.CONFORM)}
    maturity = evaluate_maturity([], items, responses)
    assert maturity["level_text"] == "未评估"
    assert "供应关系管理" in maturity["reason"]


def test_成熟度_取最弱检查域对应级别() -> None:
    items = [
        make_item("A1-1", "A1", section="安全管理"),
        make_item("A1-2", "A1", section="安全管理"),
        make_item("B1-1", "B1", section="供应关系管理"),
        make_item("B1-2", "B1", section="供应关系管理"),
    ]
    responses = {
        "A1-1": respond("A1-1", Verdict.CONFORM),
        "A1-2": respond("A1-2", Verdict.CONFORM),
        "B1-1": respond("B1-1", Verdict.NON_CONFORM),
        "B1-2": respond("B1-2", Verdict.NON_CONFORM),
    }
    maturity = evaluate_maturity([], items, responses)
    assert maturity["level_text"] == "基础级（1 级）"


# ── 自动回填 ──────────────────────────────────────────────────

def test_制度类条款不由机器预填() -> None:
    institution = make_item("A2-1", "A2", auto_rule="")
    assert not is_autofillable(institution)
    responses = apply_autofill([institution], Facts(scans_completed=1, finding_total=5,
                                                    findings_by_severity={"high": 5}))
    assert responses == {}


def test_自动回填_对无数据事实不猜() -> None:
    item = make_item("B1-6", "B1", auto_rule="R9")
    responses = apply_autofill([item], Facts(scans_completed=1))
    assert responses == {}, "has_alternative_analysis 为 None 时不得预填"


def test_自动回填_中危以上判定为不符合并带证据() -> None:
    item = make_item("C2-1", "C2", auto_rule="R1")
    facts = Facts(scans_completed=1, components_total=9, finding_total=154,
                  findings_by_severity={"critical": 20, "high": 54, "medium": 66, "low": 13,
                                        "info": 1})
    responses = apply_autofill([item], facts)
    response = responses["C2-1"]
    assert response.machine_verdict is Verdict.NON_CONFORM
    assert "140/154" in response.machine_evidence


def test_自动回填_保留人工填写内容() -> None:
    item = make_item("C2-1", "C2", auto_rule="R1")
    existing = {"C2-1": ItemResponse(item_id="C2-1", manual_verdict=Verdict.CONFORM,
                                     note="人工说明", evidence="人工证据")}
    facts = Facts(scans_completed=1, components_total=1, finding_total=3,
                  findings_by_severity={"high": 3})
    apply_autofill([item], facts, existing)
    assert existing["C2-1"].manual_verdict is Verdict.CONFORM
    assert existing["C2-1"].note == "人工说明"
    assert existing["C2-1"].machine_verdict is Verdict.NON_CONFORM
    resolved = resolve_response(existing["C2-1"])
    assert resolved.effective_verdict is Verdict.NON_CONFORM
    assert resolved.conflict is not None
