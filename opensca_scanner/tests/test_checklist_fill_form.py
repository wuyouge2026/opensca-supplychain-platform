"""填写闭环与事实取数测试：CSV 导出/导回、合并、事实序列化、CLI 行为。

重点守三类"静默出错"：
1. 导回时错填的判定被当成有效值（会算错分）；
2. 表里出现检查表没有的条款号被丢弃（会丢掉人填的判定）；
3. 事实快照里"取不到"被当成 0（会把"没查"写成"查了没有"）。
"""

from __future__ import annotations

import json
import pathlib

import pytest

from opensca_scanner.core.checklist import (
    FILL_COLUMNS,
    MANUAL_FACT_KEYS,
    ChecklistItem,
    Facts,
    FillImportResult,
    ItemResponse,
    PlatformError,
    Verdict,
    apply_autofill,
    export_fill_form,
    facts_from_dict,
    facts_from_platform,
    facts_to_dict,
    import_fill_form,
    merge_fills,
    resolve_response,
    summarize,
)
from opensca_scanner.core.checklist.facts_source import apply_fact_overrides
from opensca_scanner.core.checklist.fill_form import VERDICT_HINT

ITEM_HEADER = list(dict(FILL_COLUMNS).values())


def items() -> list[ChecklistItem]:
    """三条条款（含一条绑定 R1 的技术条款）。"""
    return [
        ChecklistItem(item_id="A1-1", section="安全管理", l1="供应链安全制度",
                      l2="主体管理责任", content="本单位是否压实供应链安全管理责任。",
                      category="管理", module="A1"),
        ChecklistItem(item_id="C2-1", section="技术防护", l1="网络安全审计情况",
                      content="是否对第三方组件开展安全风险评估和漏洞扫描。",
                      category="技术", module="C2", auto_rule="R1"),
        ChecklistItem(item_id="C5-1", section="技术防护", l1="网络安全审计情况",
                      content="上线前是否报送第三方组件使用清单。",
                      category="技术", module="C5", auto_rule="R5"),
    ]


def facts() -> Facts:
    """一份"已扫描、含中危以上漏洞"的技术事实。"""
    return Facts(
        findings_by_severity={"critical": 1, "high": 2, "medium": 3, "low": 1},
        finding_total=7,
        components_total=10,
        components_with_vulns=3,
        sbom_count=1,
        topology_nodes=12,
        topology_edges=4,
        license_total=10,
        license_allow=9,
        license_undeclared=1,
        asset_count=10,
        scans_total=1,
        scans_completed=1,
        scan_task_id=38,
    )


def write_form(tmp_path: pathlib.Path, rows: list[list[str]], *, header=None,
               encoding: str = "utf-8-sig", filename: str = "fill-form.csv") -> pathlib.Path:
    """手写一份填写表（用于构造"填错/缺列"等异常输入）。"""
    import csv

    target = tmp_path / filename
    with target.open("w", encoding=encoding, newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(header or ITEM_HEADER)
        writer.writerows(rows)
    return target


def row(item_id: str, verdict: str = "", note: str = "", evidence: str = "",
        content: str = "x") -> list[str]:
    """按填写表列顺序拼一行（只关心中间几列）。"""
    return [item_id, "安全管理", "一级", "", content, "", "", "", verdict, note, evidence]


# ── 导出 ──────────────────────────────────────────────────────

def test_导出_列头与行数(tmp_path: pathlib.Path) -> None:
    target = export_fill_form(items(), tmp_path / "f.csv")
    raw = target.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf"), "必须带 BOM，否则 Excel 打开中文乱码"
    text = target.read_text(encoding="utf-8-sig").splitlines()
    assert text[0].split(",") == ITEM_HEADER
    assert len(text) == 4, "3 条条款 + 表头"
    assert [line.split(",")[0] for line in text[1:]] == ["A1-1", "C2-1", "C5-1"]


def test_导出_保留已填内容可续填(tmp_path: pathlib.Path) -> None:
    responses = {"A1-1": ItemResponse(item_id="A1-1", manual_verdict=Verdict.PARTIAL,
                                      note="有制度但未见发布记录", evidence="制度第 3 条")}
    target = export_fill_form(items(), tmp_path / "f.csv", responses=responses)
    form = import_fill_form(target, items())
    assert form.responses["A1-1"].manual_verdict is Verdict.PARTIAL
    assert "未见发布记录" in form.responses["A1-1"].note


def test_导出_带出机器判定(tmp_path: pathlib.Path) -> None:
    responses: dict[str, ItemResponse] = {}
    apply_autofill(items(), facts(), responses)
    target = export_fill_form(items(), tmp_path / "f.csv", responses=responses)
    lines = {line.split(",")[0]: line for line in
             target.read_text(encoding="utf-8-sig").splitlines()[1:]}
    assert "不符合" in lines["C2-1"], "绑定 R1 且实测有中危以上 → 技术检测结论应已填"
    assert "中危及以上" in lines["C2-1"]


# ── 导回：正常路径 ────────────────────────────────────────────

def fill_exported_form(path: pathlib.Path, cells: dict[str, tuple[str, str, str]]) -> pathlib.Path:
    """在导出好的填写表上"代填"（按列名定位，不靠字符串拼接）。"""
    import csv

    with path.open(encoding="utf-8-sig", newline="") as handle:
        table = list(csv.reader(handle))
    index = {name: position for position, name in enumerate(table[0])}
    for line in table[1:]:
        target = line[index["条款号"]]
        if target in cells:
            verdict, note, evidence = cells[target]
            line[index["人工判定"]] = verdict
            line[index["情况说明"]] = note
            line[index["证据简述"]] = evidence
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        csv.writer(handle).writerows(table)
    return path


def test_导回_往返一致(tmp_path: pathlib.Path) -> None:
    target = fill_exported_form(
        export_fill_form(items(), tmp_path / "f.csv"),
        {"C2-1": ("符合", "填了说明", "填了证据")},
    )
    form = import_fill_form(target, items())
    assert form.ok
    assert form.filled == ["C2-1"]
    assert form.responses["C2-1"].manual_verdict is Verdict.CONFORM
    assert form.responses["C2-1"].note == "填了说明"
    assert form.responses["C2-1"].evidence == "填了证据"


def test_导出再导回可续填(tmp_path: pathlib.Path) -> None:
    """导出 → 填 → 导回 → 再导出，已填内容必须还在（支持多轮补填）。"""
    target = fill_exported_form(
        export_fill_form(items(), tmp_path / "f.csv"),
        {"A1-1": ("部分符合", "有制度无记录", "制度第 3 条")},
    )
    form = import_fill_form(target, items())
    again = export_fill_form(items(), tmp_path / "f2.csv", responses=form.responses)
    text = again.read_text(encoding="utf-8-sig")
    assert "部分符合" in text
    assert "有制度无记录" in text


def test_导回_带标记与枚举名都能识别(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "■ 符合"), row("C2-1", "NON_CONFORM"),
                                   row("C5-1", "部分符合")])
    form = import_fill_form(target, items())
    assert form.ok
    assert form.responses["A1-1"].manual_verdict is Verdict.CONFORM
    assert form.responses["C2-1"].manual_verdict is Verdict.NON_CONFORM
    assert form.responses["C5-1"].manual_verdict is Verdict.PARTIAL


def test_导回_填写人写入每条应答(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "符合")])
    form = import_fill_form(target, items(), actor="张三")
    assert form.responses["A1-1"].actor == "张三"
    assert form.actor == "张三"


def test_导回_条款号容忍全角连字符(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1－1", "符合")])
    form = import_fill_form(target, items())
    assert form.ok and "A1-1" in form.responses


# ── 导回：必须报错的输入 ──────────────────────────────────────

def test_导回_无法识别的判定必须报错(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "基本符合")])
    form = import_fill_form(target, items())
    assert not form.ok
    assert any("基本符合" in error for error in form.errors)
    assert VERDICT_HINT in form.errors[0], "报错要顺手给出允许取值"


def test_导回_数值分值不算判定(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "2")])
    form = import_fill_form(target, items())
    assert not form.ok and "2" in form.errors[0]


def test_导回_未知条款号不静默丢弃(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("Z9-9", "符合")])
    form = import_fill_form(target, items())
    assert not form.ok
    assert any("Z9-9" in error for error in form.errors)


def test_导回_重复条款号报错(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "符合"), row("A1-1", "不符合")])
    form = import_fill_form(target, items())
    assert not form.ok
    assert any("重复" in error for error in form.errors)


def test_导回_缺列直接拒绝(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "符合")], header=["条款号", "检查内容"])
    with pytest.raises(ValueError, match="缺少必需列"):
        import_fill_form(target, items())


def test_导回_文件不存在(tmp_path: pathlib.Path) -> None:
    with pytest.raises(FileNotFoundError):
        import_fill_form(tmp_path / "nope.csv", items())


# ── 导回：留空与告警 ──────────────────────────────────────────

def test_导回_留空按未评估且不臆造(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "", note="资料还没拿到")])
    form = import_fill_form(target, items())
    assert form.ok
    assert form.responses["A1-1"].manual_verdict is None, "留空不能替填写人猜成不符合"
    assert form.blank == ["A1-1"]
    assert any("没有判定" in warning for warning in form.warnings)


def test_导回_纯标记视为未填(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "—"), row("C2-1", "□")])
    form = import_fill_form(target, items())
    assert form.ok
    assert form.responses["A1-1"].manual_verdict is None
    assert form.responses["C2-1"].manual_verdict is None


def test_导回_检查表缺失行只告警(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "符合")])
    form = import_fill_form(target, items())
    assert form.ok, "少填不是错误：未填的条款按未评估处理"
    assert form.missing == ["C2-1", "C5-1"]
    assert any("找不到" in warning for warning in form.warnings)


def test_导回_忽略空行(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "符合"), row("", "")])
    form = import_fill_form(target, items())
    assert form.ok and form.ignored_rows == 1


def test_导回_检查内容不一致要告警(tmp_path: pathlib.Path) -> None:
    """拿旧版检查表导出的填写表来填，条款号相同但内容已改 → 必须告警。"""
    target = write_form(tmp_path, [row("A1-1", "符合", content="完全不一样的条款文本")])
    form = import_fill_form(target, items())
    assert form.ok, "不阻断，因为可能只是填写人顺手改了措辞"
    assert any("旧版" in warning for warning in form.warnings)


def test_导回_支持gbk编码(tmp_path: pathlib.Path) -> None:
    """Excel 另存 CSV 常见 GB18030，读不出来就等于表交不回来。"""
    target = write_form(tmp_path, [row("A1-1", "符合", note="中文说明")],
                        encoding="gb18030")
    form = import_fill_form(target, items())
    assert form.ok
    assert form.encoding == "gb18030"
    assert form.responses["A1-1"].note == "中文说明"


def test_导回_说明里带换行不串行(tmp_path: pathlib.Path) -> None:
    target = write_form(tmp_path, [row("A1-1", "符合", note="第一行\n第二行")])
    form = import_fill_form(target, items())
    assert form.ok, "带引号的多行单元格不能被拆成两行"
    assert form.responses["A1-1"].note == "第一行\n第二行"
    assert len(form.responses) == 1


# ── 合并 ──────────────────────────────────────────────────────

def test_合并_人工与机器字段共存(tmp_path: pathlib.Path) -> None:
    responses: dict[str, ItemResponse] = {}
    apply_autofill(items(), facts(), responses)
    target = write_form(tmp_path, [row("C2-1", "符合", evidence="供应商自述已检测")])
    form = import_fill_form(target, items())

    merge_fills(responses, form)
    merged = resolve_response(responses["C2-1"])
    assert merged.manual_verdict is Verdict.CONFORM, "人工判定不能被机器结果挤掉"
    assert merged.machine_verdict is Verdict.NON_CONFORM, "机器判定不能被人工填写挤掉"
    assert merged.effective_verdict is Verdict.NON_CONFORM, "取更严一方"
    assert merged.conflict is not None


def test_合并_为机器未覆盖的条款建应答() -> None:
    responses: dict[str, ItemResponse] = {}
    merge_fills(responses, FillImportResult(responses={
        "A1-1": ItemResponse(item_id="A1-1", manual_verdict=Verdict.PARTIAL),
    }))
    assert responses["A1-1"].manual_verdict is Verdict.PARTIAL


def test_合并后可直接合成(tmp_path: pathlib.Path) -> None:
    responses: dict[str, ItemResponse] = {}
    apply_autofill(items(), facts(), responses)
    form = import_fill_form(write_form(tmp_path, [row("C2-1", "符合")]), items())
    merge_fills(responses, form)
    for response in responses.values():
        resolve_response(response)
    summary = summarize(items(), responses, facts())
    assert summary.overall.judged == 2, "C2-1（机器+人工）与 C5-1（机器）可判，A1-1 未评估"
    assert summary.counts["未评估"] == 1


# ── 事实快照序列化 ────────────────────────────────────────────

def test_事实_序列化往返() -> None:
    original = facts()
    original.eol_components = ("lodash@3.0.0",)
    original.audit_report_present = False
    restored = facts_from_dict(json.loads(json.dumps(facts_to_dict(original))))
    assert restored == original
    assert isinstance(restored.eol_components, tuple)


def test_事实_未知字段忽略不炸() -> None:
    restored = facts_from_dict({"finding_total": 3, "以后新增的字段": 9})
    assert restored.finding_total == 3


def test_事实_布尔字段解析() -> None:
    restored = facts_from_dict({"audit_report_present": "是",
                                "has_alternative_analysis": "false",
                                "config_baseline_present": None})
    assert restored.audit_report_present is True
    assert restored.has_alternative_analysis is False
    assert restored.config_baseline_present is None, "None 是「未确认」，不能变 False"


def test_事实_布尔字段非法值报错() -> None:
    with pytest.raises(ValueError, match="布尔值"):
        facts_from_dict({"audit_report_present": "大概有吧"})


def test_事实_默认值全零不臆造() -> None:
    empty = Facts()
    assert empty.finding_total == 0
    assert all(getattr(empty, name) is None for name in
               ("external_registry_only", "has_alternative_analysis")), \
        "未确认的事实必须是 None，否则自动回填会把「不知道」当「否」"


def test_事实_覆盖字段生效且校验字段名() -> None:
    updated = apply_fact_overrides(facts(), {"audit_report_present": True,
                                             "container_runs_as_root": False})
    assert updated.audit_report_present is True
    assert updated.finding_total == facts().finding_total, "覆盖不应动到其他字段"
    with pytest.raises(ValueError, match="覆盖字段不在事实快照结构"):
        apply_fact_overrides(facts(), {"audit_Report": True})


# ── 平台取数：参数校验（不依赖网络） ──────────────────────────

def test_取数_缺项目直接拒绝() -> None:
    """项目是口径的一部分，缺项目会串项目数据，必须拒绝。"""
    with pytest.raises(ValueError, match="project_id"):
        facts_from_platform("http://127.0.0.1:1", project_id=0, token="t")


def test_取数_缺凭据直接拒绝() -> None:
    with pytest.raises(ValueError, match="凭据"):
        facts_from_platform("http://127.0.0.1:1", project_id=50)


def test_取数_平台不可达给出可读错误() -> None:
    with pytest.raises(PlatformError, match="平台不可达"):
        facts_from_platform("http://127.0.0.1:9", project_id=50, token="t", timeout=2)


# ── CLI ───────────────────────────────────────────────────────

def make_checklist(tmp_path: pathlib.Path) -> pathlib.Path:
    """最小检查表 docx（三条条款，其中两条命中真实映射里的 C2-1 / C5-1）。"""
    from docx import Document

    document = Document()
    table = document.add_table(rows=1, cols=6)
    for index, name in enumerate(
            ["检查域", "一级分类", "二级分类", "检查内容", "检查类别", "检查结果"]):
        table.rows[0].cells[index].text = name
    for row_values in (
        ["安全管理", "供应链安全制度", "主体管理责任", "本单位是否压实供应链安全管理责任。", "管理", "□符合"],
        ["技术防护", "网络安全审计情况", "/",
         "是否对涉及的第三方组件开展安全风险评估和漏洞扫描。", "技术", "□符合"],
        ["技术防护", "网络安全审计情况", "/",
         "上线前是否将供应链产品清单、第三方组件使用清单报送本单位。", "技术", "□符合"],
    ):
        cells = table.add_row().cells
        for index, value in enumerate(row_values):
            cells[index].text = value
    target = tmp_path / "checklist.docx"
    document.save(str(target))
    return target


def test_cli_子命令与参数() -> None:
    from opensca_scanner.core.checklist.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["facts", "--project-id", "50", "--out", "f.json"]).command == "facts"
    export = parser.parse_args(["export-form", "--checklist", "a.docx", "--out", "b.csv"])
    assert export.command == "export-form" and export.base_url
    back = parser.parse_args(["import-form", "--checklist", "a.docx", "--form", "b.csv"])
    assert back.command == "import-form" and back.actor == ""
    report = parser.parse_args(["report", "--checklist", "a.docx", "--form", "b.csv",
                               "--out", "c.docx"])
    assert report.command == "report" and report.no_strict is False
    assert parser.parse_args(["rules"]).command == "rules"


def test_cli_缺事实时报错并退出2(tmp_path: pathlib.Path,
                                 capsys: pytest.CaptureFixture[str]) -> None:
    from opensca_scanner.core.checklist.cli import main

    checklist = make_checklist(tmp_path)
    form = write_form(tmp_path, [row("A1-1", "符合")])
    code = main(["report", "--checklist", str(checklist), "--form", str(form),
                 "--out", str(tmp_path / "r.docx")])
    assert code == 2
    assert "缺少技术事实" in capsys.readouterr().err


def test_cli_写作表有错时拒绝出报告(tmp_path: pathlib.Path,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    from opensca_scanner.core.checklist.cli import main

    checklist = make_checklist(tmp_path)
    snapshot = tmp_path / "facts.json"
    snapshot.write_text(json.dumps(facts_to_dict(facts()), ensure_ascii=False), encoding="utf-8")
    form = write_form(tmp_path, [row("A1-1", "基本符合")])
    code = main(["report", "--checklist", str(checklist), "--form", str(form),
                 "--out", str(tmp_path / "r.docx"), "--facts", str(snapshot)])
    assert code == 2
    assert not (tmp_path / "r.docx").exists(), "输入有错就不应产出报告文件"
    assert "基本符合" in capsys.readouterr().err


def write_blocks(tmp_path: pathlib.Path) -> pathlib.Path:
    """报告模板里没有技术事实源的章节（标准清单/产品清单/测评方法/风险与处置…）。

    这些根键按映射清单的 ``required_roots`` 逐个补齐——引擎能推导的（t0/t10..t27_rows/
    veto/s1/s3/concl…）交给引擎，剩下的靠调用方装配，本函数只负责“不为空”。
    """
    from opensca_scanner.core.checklist import load_manifest

    heads = {str(root).split(".", 1)[0] for root in (load_manifest().get("required_roots") or [])}
    engine_roots = {"report", "s1", "s3", "concl", "sub", "cmt", "t0", "veto",
                    "veto_gates", "cycle", "maturity", "c5_indicators", "c5_groups",
                    "t27_rows"}
    data = {}
    for head in sorted(heads - engine_roots):
        if head.startswith("t") and head[1:].isdigit():
            data[head] = {}
        elif head.endswith("_rows") or head in {"standards", "products", "methods", "signers",
                                                "vulns", "risks", "risk_distribution",
                                                "cycle_tasks", "maturity_stages", "top_risks",
                                                "treatments", "priorities", "evidence",
                                                "distribution", "revisions", "improve",
                                                "bibliography"}:
            data[head] = []
    target = tmp_path / "blocks.json"
    target.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return target


def test_cli_完整闭环_导表填表出报告(tmp_path: pathlib.Path,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    from opensca_scanner.core.checklist.cli import main

    checklist = make_checklist(tmp_path)
    snapshot = tmp_path / "facts.json"
    snapshot.write_text(json.dumps(facts_to_dict(facts()), ensure_ascii=False), encoding="utf-8")
    form = tmp_path / "fill-form.csv"

    assert main(["export-form", "--checklist", str(checklist), "--facts", str(snapshot),
                 "--out", str(form)]) == 0
    assert form.exists() and (tmp_path / "填写说明.md").exists()
    output = capsys.readouterr().out
    assert "自动回填绑定" in output

    fill_exported_form(form, {"A1-1": ("部分符合", "有制度、无发布记录", "制度第 3 条")})
    report = tmp_path / "report.docx"
    code = main(["report", "--checklist", str(checklist), "--form", str(form),
                 "--facts", str(snapshot), "--blocks", str(write_blocks(tmp_path)),
                 "--out", str(report), "--actor", "张三"])
    output = capsys.readouterr().out
    assert "覆盖率" in output and "结论" in output
    assert code == 0, output
    assert report.exists() and report.stat().st_size > 0


def test_cli_规则表能打印(capsys: pytest.CaptureFixture[str]) -> None:
    from opensca_scanner.core.checklist.cli import main

    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "目标条款" in output
    assert "未绑定任何条款的规则" in output
    assert "制度/预案/培训/协议类条款永不绑定" in output


def test_cli_事实打印不泄露凭据(capsys: pytest.CaptureFixture[str],
                                 tmp_path: pathlib.Path) -> None:
    from opensca_scanner.core.checklist.cli import main

    snapshot = tmp_path / "facts.json"
    snapshot.write_text(json.dumps(facts_to_dict(facts()), ensure_ascii=False),
                        encoding="utf-8")
    assert main(["facts", "--facts", str(snapshot), "--out", str(tmp_path / "out.json")]) == 0
    output = capsys.readouterr().out
    assert "技术事实快照" in output
    for name in MANUAL_FACT_KEYS:
        assert name in output, "必须列出平台取不到、需人工确认的字段"
    assert "未确认" in output

def test_cli_绑定表状态标为建议稿(capsys: pytest.CaptureFixture[str]) -> None:
    """绑定是业务判断，状态必须显式可见，不能悄悄被当成既定规则。"""
    from opensca_scanner.core.checklist.cli import main

    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "建议稿" in output
    assert "未经确认前不应视为既定规则" in output


def test_cli_应答文件字段与服务端契约对齐(tmp_path: pathlib.Path,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    """responses.json 是给 B 阶段接口吃的：字段名与枚举名必须对齐设计 §4.3，否则 B 一定要写映射层。"""
    from opensca_scanner.core.checklist.cli import main

    checklist = make_checklist(tmp_path)
    snapshot = tmp_path / "facts.json"
    snapshot.write_text(json.dumps(facts_to_dict(facts()), ensure_ascii=False), encoding="utf-8")
    form = tmp_path / "f.csv"
    assert main(["export-form", "--checklist", str(checklist), "--facts", str(snapshot),
                 "--out", str(form)]) == 0
    fill_exported_form(form, {"A1-1": ("部分符合", "说明", "制度第 3 条")})

    out = tmp_path / "responses.json"
    assert main(["import-form", "--checklist", str(checklist), "--form", str(form),
                 "--actor", "张三", "--out", str(out)]) == 0
    capsys.readouterr()

    payload = json.loads(out.read_text(encoding="utf-8"))
    row = payload["A1-1"]
    assert row["verdict"] == "PARTIAL", "必须用枚举名（与 DB 列同值），不能是中文标签"
    assert row["situationNote"] == "说明"
    assert row["responder"] == "张三"
    assert row["evidences"] == [{"evidenceType": "TEXT", "note": "制度第 3 条"}], \
        "「证据简述」按设计 §3.2 落到 checklist_evidence，不塞进 response 行"
    assert all(item["verdict"] in {v.name for v in Verdict} for item in payload.values())
