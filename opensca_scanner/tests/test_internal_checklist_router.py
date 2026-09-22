"""检查表内部端点与分组树的测试。

守三件事：
1. 解析结果**能被 Java 直接落库**（字段齐全、类别码可用、排序连续）；
2. 脏输入返回 400 而不是 500（服务间接口，稳定性优先）；
3. 「绑定表是建议稿」这个状态必须能传到平台侧，不能被中间层吃掉。
"""

from __future__ import annotations

import asyncio
import io
import pathlib

import pytest
from docx import Document
from fastapi import HTTPException
from starlette.datastructures import UploadFile

from opensca_scanner.core.checklist import ChecklistItem, build_section_tree
from opensca_scanner.service.auth import require_internal_token
from opensca_scanner.service.routers.internal_checklist import (
    CATEGORY_CODES,
    parse_template,
    router,
)

HEADER = ["检查域", "一级分类", "二级分类", "检查内容", "检查类别", "检查结果"]
# 与仓库里真实的导入映射同形的最小清单：两条技术条款命中真实绑定表里的 C2-1 / C5-1
ROWS = [
    ["安全管理", "供应链安全制度", "主体管理责任", "民航领域各级单位是否压实供应链安全管理责任。", "管理", "□符合"],
    ["技术防护", "网络安全审计情况", "/",
     "是否对涉及的第三方组件开展安全风险评估和漏洞扫描。", "技术", "□符合"],
    ["技术防护", "网络安全审计情况", "/",
     "上线前是否将供应链产品清单、第三方组件使用清单报送本单位。", "技术", "□符合"],
]


def checklist_bytes(rows: list[list[str]] | None = None,
                   header: list[str] | None = None) -> bytes:
    """生成一份最小检查表 docx 的字节内容（不落仓库外文件）。"""
    document = Document()
    columns = header or HEADER
    table = document.add_table(rows=1, cols=len(columns))
    for index, name in enumerate(columns):
        table.rows[0].cells[index].text = name
    for row in rows or ROWS:
        cells = table.add_row().cells
        for index, value in enumerate(row):
            cells[index].text = value
    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()


def upload(payload: bytes, filename: str = "checklist.docx") -> UploadFile:
    """构造 FastAPI 的 UploadFile。"""
    return UploadFile(file=io.BytesIO(payload), filename=filename)


def parse(payload: bytes, filename: str = "checklist.docx") -> dict:
    """同步调用 async 路由函数。"""
    return asyncio.run(parse_template(upload(payload, filename)))


# ── 分组树 ────────────────────────────────────────────────────

def make_items(*specs: tuple[str, str, str]) -> list[ChecklistItem]:
    """按 (检查域, 一级, 二级) 造条款，item_id 用序号占位。"""
    return [
        ChecklistItem(item_id=f"X-{index}", section=domain, l1=l1, l2=l2, content="c",
                      module="X")
        for index, (domain, l1, l2) in enumerate(specs, start=1)
    ]


def test_分组树_三级路径与父子关系() -> None:
    sections = build_section_tree(make_items(
        ("安全管理", "供应链安全制度", "主体管理责任"),
        ("安全管理", "供应链安全制度", "部门协调配合"),
        ("技术防护", "网络安全审计情况", ""),
    ))
    by_path = {section.path: section for section in sections}

    assert set(by_path) == {
        "安全管理",
        "安全管理/供应链安全制度",
        "安全管理/供应链安全制度/主体管理责任",
        "安全管理/供应链安全制度/部门协调配合",
        "技术防护",
        "技术防护/网络安全审计情况",
    }
    assert by_path["安全管理"].level == 1
    assert by_path["安全管理"].parent_path == ""
    assert by_path["安全管理/供应链安全制度/主体管理责任"].parent_path == "安全管理/供应链安全制度"


def test_分组树_子树计数与首次出现顺序() -> None:
    sections = build_section_tree(make_items(
        ("技术防护", "网络安全审计情况", ""),
        ("安全管理", "供应链安全制度", "主体管理责任"),
        ("安全管理", "供应链安全制度", "部门协调配合"),
    ))
    by_path = {section.path: section for section in sections}

    # 父节点计数含子节点（界面上的"该域共 N 条"直接用它）
    assert by_path["安全管理"].item_count == 2
    assert by_path["安全管理/供应链安全制度"].item_count == 2
    assert by_path["安全管理/供应链安全制度/主体管理责任"].item_count == 1
    # 顺序 = 条款首次出现顺序；父节点先于子节点
    assert [section.path for section in sections][:3] == [
        "技术防护", "技术防护/网络安全审计情况", "安全管理",
    ]
    assert [section.sort_order for section in sections] == [1, 2, 3, 4, 5, 6]


def test_分组树_二级分类为空时只有两级() -> None:
    sections = build_section_tree(make_items(("技术防护", "网络安全审计情况", "")))
    assert [section.path for section in sections] == ["技术防护", "技术防护/网络安全审计情况"]
    assert all(section.level <= 2 for section in sections)


def test_分组树_空条款返回空树() -> None:
    assert build_section_tree([]) == []


# ── 解析端点 ──────────────────────────────────────────────────

def test_解析_结构可直接落库() -> None:
    result = parse(checklist_bytes())

    assert result["sourceFormat"] == "docx"
    assert result["itemCount"] == 3
    assert len(result["checksum"]) == 16
    # 条款：排序从 1 连续、分组路径与树一致
    orders = [item["sortOrder"] for item in result["items"]]
    assert orders == [1, 2, 3]
    assert result["items"][0]["sectionPath"] == "安全管理/供应链安全制度/主体管理责任"
    assert result["items"][1]["sectionPath"] == "技术防护/网络安全审计情况"
    # 类别：中文 → 落库枚举，原值一并回传
    assert result["items"][0]["category"] == CATEGORY_CODES["管理"]
    assert result["items"][0]["categoryRaw"] == "管理"
    assert result["items"][1]["category"] == "TECHNICAL"
    # 分组树存在且带层级
    assert any(section["level"] == 1 for section in result["sections"])
    assert all({"path", "name", "level", "parentPath", "sortOrder", "itemCount"}
               <= set(section) for section in result["sections"])


def test_解析_绑定表落到条款上() -> None:
    """C2-1/C5-1 在真实映射表里各绑一条规则；绑定必须出现在 autoRuleCode 上。"""
    result = parse(checklist_bytes())
    bound = {item["itemNo"]: item["autoRuleCode"] for item in result["items"]}

    assert bound["C2-1"] == "R1"
    assert bound["C5-1"] == "R5"
    assert bound["A1-1"] == "", "未绑定的条款必须是空串，而不是猜一个规则"
    assert result["autoBound"] == {"C2-1": "R1", "C5-1": "R5"}
    assert "R6" in result["unboundRules"], "有意不绑的规则要如实回传"
    assert result["bindingProblems"] == [], "真实检查表上绑定校验必须零问题"


def test_解析_绑定表状态透传到平台侧() -> None:
    """绑定表是建议稿——这个状态必须能传到 Java/界面，不能被中间层吃掉。"""
    result = parse(checklist_bytes())
    assert "建议稿" in result["autoRulesStatus"]


def test_解析_术语替换按映射表顺序且只回命中项() -> None:
    result = parse(checklist_bytes())
    rows = result["substitutions"]

    assert rows, "示例清单含「民航领域」等词，应命中替换表"
    assert all({"pattern", "replacement", "count"} <= set(row) for row in rows)
    assert all(row["count"] > 0 for row in rows), "没命中的不该出现在结果里"
    patterns = [row["pattern"] for row in rows]
    assert "民航领域各级单位" in patterns
    # 去领域化真的作用到了条款正文
    assert "民航领域" not in result["items"][0]["content"]
    assert "民航领域" in result["items"][0]["contentRaw"]


def test_解析_空文件返回400() -> None:
    with pytest.raises(HTTPException) as error:
        parse(b"")
    assert error.value.status_code == 400
    assert "空" in error.value.detail


def test_解析_超大文件返回400(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "opensca_scanner.service.routers.internal_checklist.MAX_TEMPLATE_BYTES", 100
    )
    with pytest.raises(HTTPException) as error:
        parse(checklist_bytes())
    assert error.value.status_code == 400
    assert "过大" in error.value.detail


def test_解析_损坏文件返回400而不是500() -> None:
    with pytest.raises(HTTPException) as error:
        parse(b"this is not a docx", "broken.docx")
    assert error.value.status_code == 400
    assert "解析失败" in error.value.detail


def test_解析_表头不对返回400并给出原因() -> None:
    """表头没有「检查内容」列 → 找不到检查表，必须 400 并说清楚，而不是静默产出 0 条。"""
    with pytest.raises(HTTPException) as error:
        parse(checklist_bytes(header=["检查域", "一级分类", "二级分类", "条款描述",
                                      "检查类别", "检查结果"], rows=[]))
    assert error.value.status_code == 400
    assert "检查内容" in error.value.detail

def test_解析_缺二级分类列也能用() -> None:
    """检查表列会有增删，缺「二级分类」不应让整个导入失败。"""
    document = Document()
    header = ["检查域", "一级分类", "检查内容", "检查类别"]
    table = document.add_table(rows=1, cols=len(header))
    for index, name in enumerate(header):
        table.rows[0].cells[index].text = name
    cells = table.add_row().cells
    for index, value in enumerate(["技术防护", "网络安全审计情况", "是否开展源代码审计。", "技术"]):
        cells[index].text = value
    buffer = io.BytesIO()
    document.save(buffer)

    result = parse(buffer.getvalue())
    assert result["itemCount"] == 1
    assert result["items"][0]["sectionPath"] == "技术防护/网络安全审计情况"


# ── 接线 ──────────────────────────────────────────────────────

def test_路由要求内部凭据() -> None:
    """fail-closed：路由必须带 require_internal_token 依赖，不能裸奔。"""
    assert router.prefix == "/internal/checklist"
    dependencies = [getattr(dep, "dependency", None) for dep in router.dependencies]
    assert require_internal_token in dependencies

def test_分组树_分类名含斜杠时不破坏父子关系() -> None:
    """真实检查表里有「总体方针/策略」这种自带斜杠的分类名。

    物化路径用 `/` 分层，名字里的 `/` 必须转义——否则一层被拆成两层、
    父节点找不着（真实 105 条检查表验证时逮到的 bug）。
    """
    sections = build_section_tree(make_items(
        ("安全管理", "供应链安全制度", "总体方针/策略"),
        ("安全管理", "供应链安全制度", "部门协调配合"),
    ))
    paths = [section.path for section in sections]

    assert paths == [
        "安全管理",
        "安全管理/供应链安全制度",
        "安全管理/供应链安全制度/总体方针%2F策略",
        "安全管理/供应链安全制度/部门协调配合",
    ], "含斜杠的名字必须编码成 %2F，否则路径层级数会错"
    by_path = {section.path: section for section in sections}
    assert by_path["安全管理/供应链安全制度/总体方针%2F策略"].name == "总体方针/策略", \
        "name 存原名（人看的），path 存编码（技术键）"
    assert by_path["安全管理/供应链安全制度/总体方针%2F策略"].level == 3
    assert by_path["安全管理/供应链安全制度/总体方针%2F策略"].parent_path == "安全管理/供应链安全制度"
    # 每个父节点都必须真的存在（这是被冲断时的直接症状）
    assert all(section.parent_path in by_path for section in sections if section.parent_path)


def test_路径拼接_与分组树同源() -> None:
    """条款落点与分组树必须用同一个函数算，否则两边会漂。"""
    from opensca_scanner.core.checklist import section_path

    assert section_path("安全管理", "供应链安全制度", "总体方针/策略") == \
        "安全管理/供应链安全制度/总体方针%2F策略"
    assert section_path("技术防护", "网络安全审计情况", "") == "技术防护/网络安全审计情况"
    assert section_path("", "", "") == ""


# ── ②切片一：规则执行端点与结构化证据 ────────────────────────

RICH_FACTS = {
    "findings_by_severity": {"critical": 1, "high": 16, "medium": 34, "low": 2},
    "finding_total": 53, "fix_version_available": 39,
    "components_total": 13, "components_with_vulns": 13, "sbom_count": 1,
    "topology_nodes": 14, "topology_edges": 3,
    "license_total": 13, "license_allow": 12, "license_review": 1,
    "license_deny": 0, "license_undeclared": 1,
    "asset_count": 13, "sast_findings": 10, "secret_findings": 4,
    "scans_total": 2, "scans_completed": 1, "scan_task_id": 38,
    "external_registry_only": True, "has_alternative_analysis": False,
    "eol_components": [],
}


def test_规则_结论必带文本与结构化证据() -> None:
    """守门：每条规则给出结论时，必须同时有给人看的文本与给界面用的结构化证据。

    分开写就会漂：报告说 51 条、界面说 13 条。两者都由 `AutoFillResult` 一起产出。
    """
    from opensca_scanner.core.checklist import Facts, RULES

    facts = Facts(**{**RICH_FACTS, "eol_components": ()})
    produced = 0
    for code, rule in RULES.items():
        result = rule.evaluate(facts)
        if result is None:
            continue
        produced += 1
        assert result.evidence, f"{code} 缺少文本理由"
        assert result.evidence_json, f"{code} 缺少结构化证据"
        assert all("type" in row for row in result.evidence_json), f"{code} 证据缺 type"
    assert produced >= 9, f"应有足够多的规则被触发，实际 {produced}"


def test_端点_预填与跳过() -> None:
    from opensca_scanner.service.routers.internal_checklist import autofill

    result = autofill({
        "projectId": 50,
        "facts": RICH_FACTS,
        "items": [{"itemNo": "C2-1", "autoRuleCode": "R1"},
                  {"itemNo": "B3-7", "autoRuleCode": "R3"},
                  {"itemNo": "C3-1", "autoRuleCode": "R10"},
                  {"itemNo": "A1-1", "autoRuleCode": ""}],
    })

    assert result["filled"] == 2
    by_no = {row["itemNo"]: row for row in result["responses"]}
    assert by_no["C2-1"]["verdict"] == "NON_CONFORM"
    assert by_no["C2-1"]["verdictLabel"] == "不符合", "枚举名给机器、中文给界面"
    assert by_no["B3-7"]["verdict"] == "CONFORM"
    reasons = {row["itemNo"]: row["reason"] for row in result["skipped"]}
    assert "无数据" in reasons["C3-1"], "未确认事实应跳过而不是猜"
    assert "未绑定" in reasons["A1-1"]
    assert "建议稿" in result["autoRulesStatus"]


def test_端点_证据占位替换为真实项目() -> None:
    from opensca_scanner.service.routers.internal_checklist import autofill

    result = autofill({"projectId": 50, "facts": RICH_FACTS,
                       "items": [{"itemNo": "C2-1", "autoRuleCode": "R1"},
                                 {"itemNo": "B3-7", "autoRuleCode": "R3"}]})
    urls = [row.get("url", "") for item in result["responses"] for row in item["machineEvidence"]]
    assert any("projectId=50" in url for url in urls)
    assert all("{projectId}" not in url for url in urls)

    # 没有项目 ID 时原样保留占位，不猜
    plain = autofill({"facts": RICH_FACTS, "items": [{"itemNo": "B3-7", "autoRuleCode": "R3"}]})
    urls = [row.get("url", "") for item in plain["responses"] for row in item["machineEvidence"]]
    assert any("{projectId}" in url for url in urls)


def test_端点_文本与结构化证据同源() -> None:
    from opensca_scanner.service.routers.internal_checklist import autofill

    result = autofill({"projectId": 50, "facts": RICH_FACTS,
                       "items": [{"itemNo": "C2-1", "autoRuleCode": "R1"}]})
    row = result["responses"][0]
    evidence = next(e for e in row["machineEvidence"] if e["type"] == "FINDING_LIST")

    assert "51/53" in row["machineReason"]
    assert evidence["count"] == 51, "同一处产出，数字必须一致"


def test_端点_脏负载给可读原因而不是500() -> None:
    from opensca_scanner.service.routers.internal_checklist import autofill

    for payload in ({"items": [{"itemNo": "C2-1", "autoRuleCode": "R1"}]},
                    {"facts": {"finding_total": "not-an-int"}, "items": [{"itemNo": "x"}]}):
        try:
            autofill(payload)
            raise AssertionError("应当返回 400")
        except HTTPException as error:
            assert error.status_code == 400

    dirty = autofill({"facts": RICH_FACTS, "items": [
        {"itemNo": "C2-1", "autoRuleCode": "R99"}, {"itemNo": ""}, "not-a-dict"]})
    assert dirty["filled"] == 0
    assert len(dirty["skipped"]) == 3
