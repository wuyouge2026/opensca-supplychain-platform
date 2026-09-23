"""检查表导入器测试：术语替换、模块映射、幂等、关键项来源、错误处理。

测试自带一份最小检查表 fixture（不依赖仓库外的清单文件），保证 CI 可跑。
真实 105 条清单的导入在端到端脚本里验证。
"""

from __future__ import annotations

import pathlib

import pytest
from docx import Document

from opensca_scanner.core.checklist.importer import (
    ImportResult,
    apply_terminology,
    import_checklist_docx,
    match_module,
)

HEADER = ["检查域", "一级分类", "二级分类", "检查内容", "检查类别", "检查结果"]
DEFAULT_ROWS = [
    ["安全管理", "供应链安全制度", "主体管理责任",
     "民航领域各级单位是否压实供应链安全管理责任，中国民用航空管理局统筹负责。", "管理", "□符合"],
    ["安全管理", "供应链安全制度", "总体方针/策略",
     "是否明确供应链安全的总体方针、安全制度和策略。", "管理", "□符合"],
    ["安全管理", "供应链参与人员管理", "/",
     "供应商是否设置网络安全负责人，配备一名具备独立决策能力的负责人。", "管理", "□符合"],
    ["技术防护", "网络安全审计情况", "/",
     "在项目开发建设时，是否对涉及的第三方组件开展安全风险评估和漏洞扫描。", "技术", "□符合"],
    ["技术防护", "网络安全审计情况", "/",
     "在应用系统开发上线前是否将供应链产品清单、第三方组件使用清单报送本单位。", "技术", "□符合"],
]


def make_checklist(tmp_path: pathlib.Path, rows: list[list[str]] | None = None,
                   header: list[str] | None = None) -> pathlib.Path:
    """生成一份最小检查表 docx。"""
    document = Document()
    table = document.add_table(rows=1, cols=len(header or HEADER))
    for index, name in enumerate(header or HEADER):
        table.rows[0].cells[index].text = name
    for row in rows or DEFAULT_ROWS:
        cells = table.add_row().cells
        for index, value in enumerate(row):
            if index < len(cells):
                cells[index].text = value
    target = tmp_path / "checklist.docx"
    document.save(str(target))
    return target


# ── 术语替换 ──────────────────────────────────────────────────

def test_术语替换_顺序敏感() -> None:
    text, hits = apply_terminology(
        "民航领域数据泄露",
        [["民航领域数据", "本单位数据"], ["民航领域", "本单位"]],
    )
    assert text == "本单位数据泄露", "长模式必须在前，否则只剩半个词被替换"
    assert hits == {"民航领域数据": 1}


def test_术语替换_命中次数被统计() -> None:
    text, hits = apply_terminology("供应商与供应商", [["供应链厂商", "供应商"], ["被检测单位", "本单位"]])
    assert text == "供应商与供应商"
    assert hits == {}


def test_术语替换_格式错误项被跳过不影响其余() -> None:
    text, _hits = apply_terminology("ab", [["x"], ["a", "A"]])
    assert text == "Ab"


# ── 模块映射 ──────────────────────────────────────────────────

def test_模块匹配_首命中生效() -> None:
    rules = [
        {"module": "A1", "domain": "安全管理", "l1": "供应链安全制度",
         "l2": ["主体管理责任"]},
        {"module": "A2", "domain": "安全管理"},
    ]
    row = {"domain": "安全管理", "l1": "供应链安全制度", "l2": "主体管理责任", "content_raw": "x"}
    assert match_module(row, rules) == "A1"
    row["l2"] = "总体方针/策略"
    assert match_module(row, rules) == "A2", "兜底规则必须排在具体规则之后"


def test_模块匹配_同域条款靠关键词区分() -> None:
    rules = [
        {"module": "A1", "domain": "安全管理", "l1": "供应链参与人员管理",
         "content_any": ["网络安全负责人"]},
        {"module": "A3", "domain": "安全管理", "l1": "供应链参与人员管理"},
    ]
    base = {"domain": "安全管理", "l1": "供应链参与人员管理", "l2": ""}
    assert match_module({**base, "content_raw": "供应商是否设置网络安全负责人"}, rules) == "A1"
    assert match_module({**base, "content_raw": "是否对参与人员开展教育培训"}, rules) == "A3"


def test_模块匹配_未命中返回空串() -> None:
    assert match_module({"domain": "未知域", "l1": "x", "l2": "", "content_raw": "y"}, []) == ""


# ── 导入 ──────────────────────────────────────────────────────

def test_导入_字段与去领域化(tmp_path: pathlib.Path) -> None:
    result = import_checklist_docx(make_checklist(tmp_path))
    assert isinstance(result, ImportResult)
    assert len(result.items) == len(DEFAULT_ROWS)
    assert result.source_rows == len(DEFAULT_ROWS)

    first = result.items[0]
    assert "民航领域" not in first.content and "中国民用航空管理局" not in first.content
    assert "民航领域各级单位" in first.content_raw, "原文必须保留以便追溯"
    assert first.module == "A1" or first.module == "A2"
    assert first.category == "管理"
    assert result.terminology_hits, "应统计到术语替换命中"
    assert result.columns["content"] == 3


def test_导入_无映射规则时全部进未归模块报警(tmp_path: pathlib.Path) -> None:
    result = import_checklist_docx(make_checklist(tmp_path), mapping={})
    assert len(result.unmapped_rows) == len(DEFAULT_ROWS)
    assert not result.ok, "有未归模块的条款时导入结果不可用"
    assert any("未归到模块" in note for note in result.notes)


def test_导入_幂等_同一份清单checksum相同(tmp_path: pathlib.Path) -> None:
    path = make_checklist(tmp_path)
    first = import_checklist_docx(path)
    second = import_checklist_docx(path)
    assert first.checksum == second.checksum
    assert first.checksum != ""


def test_导入_内容变化则checksum变化(tmp_path: pathlib.Path) -> None:
    path = make_checklist(tmp_path)
    before = import_checklist_docx(path).checksum
    changed = [list(row) for row in DEFAULT_ROWS]
    changed[0][3] = "改了内容的条款"
    after = import_checklist_docx(make_checklist(tmp_path, changed)).checksum
    assert before != after


def test_导入_表头缺必需列时报错(tmp_path: pathlib.Path) -> None:
    header = ["检查域", "一级分类", "备注"]
    with pytest.raises(ValueError, match="缺必需列"):
        import_checklist_docx(make_checklist(tmp_path, header=header))


def test_导入_文件不存在时报错(tmp_path: pathlib.Path) -> None:
    with pytest.raises(FileNotFoundError):
        import_checklist_docx(tmp_path / "missing.docx")


def test_导入_空行被忽略(tmp_path: pathlib.Path) -> None:
    rows = [list(row) for row in DEFAULT_ROWS] + [["", "", "", "", "", ""]]
    result = import_checklist_docx(make_checklist(tmp_path, rows))
    assert len(result.items) == len(DEFAULT_ROWS)


# ── 关键项来源 ────────────────────────────────────────────────

def test_关键项_清单有列时以清单为准(tmp_path: pathlib.Path) -> None:
    header = [*HEADER[:-1], "关键项", "检查结果"]
    rows = [[*row[:-1], mark, row[-1]] for row, mark in zip(DEFAULT_ROWS, ["K", "", "K", "", ""], strict=False)]
    result = import_checklist_docx(make_checklist(tmp_path, rows, header))
    assert result.key_items == [result.items[0].item_id, result.items[2].item_id]
    assert result.items[0].key_item is True
    assert result.items[1].key_item is False


def test_关键项_清单无列且无关键词时不臆造(tmp_path: pathlib.Path) -> None:
    result = import_checklist_docx(make_checklist(tmp_path), mapping={"modules": []})
    assert result.key_items == []
    assert any("不臆造关键项" in note for note in result.notes), result.notes


def test_导入_分组名也去领域化(tmp_path: pathlib.Path) -> None:
    """分组名（检查域/一级/二级分类）必须和正文一起过术语表。

    只清正文的话，报告的分组列会写「供应链厂商监督管理」而正文写「供应商」，
    同一份报告两套叫法——真实 105 条导入时 6 个分组名中招。
    """
    path = make_checklist(tmp_path, rows=[
        ["安全管理", "供应关系管理制度", "供应链厂商监督管理",
         "被检测单位是否制定供应链厂商监督管理细则。", "管理", "□符合"],
    ])
    result = import_checklist_docx(path)
    item = result.items[0]

    assert item.section == "安全管理"
    assert item.l1 == "供应关系管理制度"
    assert item.l2 == "供应商监督管理", "分组名里的「供应链厂商」必须被替换成「供应商」"
    assert "供应商" in item.content and "厂商" not in item.content
    assert item.content_raw.startswith("被检测单位是否制定供应链厂商"), "原文必须留着"


def test_导入_模块映射仍按原表值匹配(tmp_path: pathlib.Path) -> None:
    """映射规则是按检查表原文写的，不能拿替换后的词去匹配（否则规则会莫名失效）。"""
    path = make_checklist(tmp_path, rows=[
        ["技术防护", "网络安全审计情况", "/",
         "在应用系统开发上线前是否将供应链产品清单、第三方组件使用清单报送本单位。", "技术", "□符合"],
    ])
    result = import_checklist_docx(path)

    assert result.unmapped_rows == [], "去领域化不应把条款弄成未归模块"
    assert result.items[0].module == "C5", "仍按「上线前」命中 C5 规则"
