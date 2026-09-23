"""检查表渲染器测试：映射清单校验、缺键拦截、枚举单值、参数化签署栏、真实渲染。

渲染测试依赖随包分发的模板与映射清单；两者缺失时跳过（不影响其他用例）。
"""

from __future__ import annotations

import pathlib

import pytest

from opensca_scanner.core.checklist import (
    ChecklistItem,
    ChecklistReportRenderer,
    Facts,
    ItemResponse,
    Verdict,
    apply_autofill,
    apply_params,
    build_context,
    default_manifest_path,
    default_template_path,
    load_manifest,
    resolve_response,
    summarize,
    validate_context,
    validate_manifest,
)

TEMPLATE_READY = default_template_path().exists() and default_manifest_path().exists()
requires_assets = pytest.mark.skipif(not TEMPLATE_READY, reason="模板或映射清单未随包分发")


def make_items() -> list[ChecklistItem]:
    return [
        ChecklistItem(item_id="A1-1", section="安全管理", l1="供应链安全制度", content="条款 A1-1",
                      key_item=True, module="A1"),
        ChecklistItem(item_id="C2-1", section="技术防护", l1="使用第三方组件安全情况",
                      content="条款 C2-1", module="C2", auto_rule="R1"),
    ]


def make_blocks() -> dict:
    """第二章/第五章/第六~九章等无法由引擎推导的内容（真实使用时由服务侧装配）。"""
    return {
        "standards": [{"no": "1", "name": "GB/T 43698—2024", "version": "2024"}],
        "products": [{"i": "1", "name": "示例产品", "version": "v1.0",
                      "role": "☑ 供方 □ 需方", "clauses": "A/B/C"}],
        "methods": [{"method": "测试", "done": "☑ 是 □ 否", "target": "交付物 SCA"}],
        "signers": [{"role": "报告编制人", "name": "", "duty": "", "sign": "", "date": ""}],
        "t5": {key: "（略）" for key in ("name", "version", "type", "lang", "deploy", "usage",
                                        "users", "level")},
        "t6": {key: "（略）" for key in ("model", "toolchain", "isolation", "detection",
                                        "assetlib", "component_source")},
        "t7": {key: "（略）" for key in ("graph", "graph_level", "graph_updated", "sbom_format",
                                        "components", "direct", "indirect")},
        "t28": {"strength": "（优势）", "improve": "（需改进）", "weak": "（短板）"},
        "t36": {"total": "1", "risky": "1", "residual": "1", "effective": "0"},
        "t46": {"next_date": "2026 年 12 月", "review_mode": "☑ 材料复核", "cycle": "☑ 3 个月"},
        "cycle_tasks": [{"code": "T01", "task": "组织层检测", "interval": "12 个月",
                         "actual": "未提供", "status": "■ 未达标", "last": "—"}],
        "maturity_stages": [{"stage": "测评选型", "org": "未评估", "system": "未评估",
                             "risk": "未评估", "level": "未评估"}],
        "vulns": [{"i": "1", "id": "CVE-2021-44228", "component": "log4j-core",
                   "version": "2.14.1", "severity": "■ Critical □ High",
                   "publicity": "■ 已公开 □ 未公开", "fix": "■ 未修复",
                   "advice": "升级至 2.17.1"}],
        "risks": [{"no": "R-01", "stage": "开发", "desc": "存在未修复漏洞", "p": "3", "s": "3",
                   "level": "9", "exists": "■ 是 □ 否", "basis": "实测", "action": "整改",
                   "vp": "2", "vs": "2", "vlevel": "4", "note": ""}],
        "risk_distribution": [{"stage": "开发", "item_count": "1", "risky": "1", "ratio": "100%"},
                              {"stage": "合计", "item_count": "1", "risky": "1", "ratio": "100%"}],
        "top_risks": [{"no": "R-01", "desc": "存在未修复漏洞", "level": "■ 高 □ 中 □ 低",
                       "module": "C2 开源组件", "clause": "R1"}],
        "treatments": [{"no": "R-01", "strategy": "■ 降低", "action": "升级", "owner": "研发",
                        "due": "30 天内"}],
        "priorities": [{"level": "P0", "item": "整改漏洞", "due": "2026-10-20"}],
        "evidence": [{"i": "1", "name": "扫描结果", "type": "■ 扫描结果", "clause": "C2",
                      "owner": "本平台", "date": "2026-09-21"}],
        "distribution": [{"name": "被评估方管理层", "value": "☑ 是 □ 否"}],
        "revisions": [{"version": "v1.0", "date": "2026-09-21", "editor": "编制人",
                       "note": "首版", "scope": "全文"}],
        "improve": ["整改漏洞", "补齐材料"],
        "bibliography": [{"no": "1", "name": "GB/T 43698—2024"}],
    }


def make_context() -> dict:
    items = make_items()
    facts = Facts(scans_completed=1, components_total=9, asset_count=9, finding_total=154,
                  findings_by_severity={"critical": 20, "high": 54, "medium": 66, "low": 13,
                                        "info": 1},
                  license_total=9, license_allow=7, license_review=2, sbom_count=1,
                  topology_nodes=3, topology_edges=2, external_registry_only=True,
                  audit_report_present=False, container_runs_as_root=True,
                  has_alternative_analysis=False)
    responses: dict[str, ItemResponse] = {"A1-1": ItemResponse(item_id="A1-1")}
    apply_autofill(items, facts, responses)
    responses["A1-1"].manual_verdict = Verdict.PARTIAL
    for response in responses.values():
        resolve_response(response)
    summary = summarize(items, responses, facts)
    return build_context(
        report={"no": "SSR-TEST", "target": "示例", "owner": "示例", "assessor": "示例",
                "class": "☑ 内部公开 □ 受控 □ 保密", "version": "v1.0", "date": "2026-09-21"},
        items=items,
        responses=responses,
        summary=summary,
        facts=facts,
        blocks=make_blocks(),
    )


# ── 清单与上下文校验 ──────────────────────────────────────────

@requires_assets
def test_映射清单自身结构合法() -> None:
    assert validate_manifest(load_manifest()) == []


@requires_assets
def test_清单声明了必需根键与枚举() -> None:
    manifest = load_manifest()
    assert len(manifest["required_roots"]) == 54
    assert "grade" in manifest["enums"]
    assert "不予评级" in manifest["enums"]["grade"]


@requires_assets
def test_缺根键会被拦下() -> None:
    context = make_context()
    context.pop("evidence")
    problems = validate_context(load_manifest(), context)
    assert any("evidence" in problem for problem in problems)


@requires_assets
def test_枚举写成整行勾选会被拦下() -> None:
    """R3 要求勾选列写单值；把"□ 通过 □ 不通过"整行塞进去必须报错。"""
    context = make_context()
    context["veto_gates"][0]["result"] = "□ 通过 □ 不通过"
    problems = validate_context(load_manifest(), context)
    assert any("veto_gates" in problem and "枚举" in problem for problem in problems)


@requires_assets
def test_枚举取值合法时不报错() -> None:
    context = make_context()
    problems = validate_context(load_manifest(), context)
    assert problems == [], problems[:5]


# ── 渲染 ──────────────────────────────────────────────────────

@requires_assets
def test_渲染产出可打开且无残留占位(tmp_path: pathlib.Path) -> None:
    from docx import Document

    renderer = ChecklistReportRenderer()
    output = tmp_path / "report.docx"
    renderer.render(make_context(), output, params={"报告编号": "SSR-TEST-001"})
    assert output.exists()

    document = Document(str(output))
    text = "\n".join(paragraph.text for paragraph in document.paragraphs)
    for table in document.tables:
        for row in table.rows:
            for cell in row.cells:
                text += "\n" + cell.text
    assert "___" not in text
    assert "{{" not in text and "{%" not in text
    assert "SSR-TEST-001" in text


@requires_assets
def test_严格模式缺键不产出报告(tmp_path: pathlib.Path) -> None:
    context = make_context()
    context.pop("improve")
    output = tmp_path / "should-not-exist.docx"
    with pytest.raises(ValueError, match="校验未通过"):
        ChecklistReportRenderer().render(context, output)
    assert not output.exists(), "校验不通过时不应留下半成品报告"


@requires_assets
def test_非严格模式可产出草稿(tmp_path: pathlib.Path) -> None:
    context = make_context()
    context.pop("improve")
    output = tmp_path / "draft.docx"
    ChecklistReportRenderer().render(context, output, strict=False)
    assert output.exists()


# ── 参数化签署栏 ──────────────────────────────────────────────

def test_签署栏按参数生成且缺省不覆盖() -> None:
    context = {"report": {}, "signers": [{"role": "占位"}]}
    params = {
        "报告编号": "SSR-2026-0921-ft01",
        "版本": "v1.1",
        "签署栏": {
            "报告编制人": {"姓名": "张三", "职务": "安全工程师", "日期": "2026-09-21"},
            "审核人": {"姓名": "李四", "职务": "技术负责人"},
        },
    }
    apply_params(context, params)
    assert context["report"]["no"] == "SSR-2026-0921-ft01"
    assert context["report"]["version"] == "v1.1"
    roles = [row["role"] for row in context["signers"]]
    assert roles == ["报告编制人", "审核人"]
    assert context["signers"][0]["name"] == "张三"


def test_参数为空时不动上下文() -> None:
    context = {"report": {"no": "SSR-X"}, "signers": [{"role": "占位"}]}
    apply_params(context, None)
    assert context["report"]["no"] == "SSR-X"
    assert context["signers"] == [{"role": "占位"}]


# ── 阈值来自映射清单（避免"报告写 A 口径、引擎按 B 口径算"的静默漂移） ──

@requires_assets
def test_阈值来自映射清单() -> None:
    from opensca_scanner.core.checklist import DEFAULT_THRESHOLDS, thresholds_from_manifest

    thresholds = thresholds_from_manifest(load_manifest())
    assert thresholds["coverage_min"] == 0.9
    assert thresholds["grade_bands"]["excellent_min"] == 91.0
    assert thresholds["maturity"]["advanced"] == 0.85
    assert thresholds["exemption_max_for_pass"] == 0.20
    # 清单缺项时回落引擎默认值，不抛错
    fallback = thresholds_from_manifest({})
    assert fallback == DEFAULT_THRESHOLDS


@requires_assets
def test_上下文恒含14条子模块小计与三张大模块小计表() -> None:
    context = make_context()
    for module in ("a1", "a2", "a3", "a4", "b1", "b2", "b3", "b4", "b5",
                   "c1", "c2", "c3", "c4", "c5"):
        assert module in context["sub"], f"缺少 {module} 小计（模板固定 14 行，缺一即渲染失败）"
    assert len(context["t14_rows"]) >= 2
    assert len(context["t20_rows"]) >= 2
    assert len(context["t26_rows"]) >= 2
