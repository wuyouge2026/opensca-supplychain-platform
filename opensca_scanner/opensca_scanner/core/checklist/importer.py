"""检查表导入器：把检查表文件（docx）翻译成平台的条款结构。

三件事一起做，全部由 ``rules/checklist_import_map.yaml`` 驱动，改配置不改代码：

1. **去领域化**：按术语替换表把行业专属主体与词语换成通用表述（原文另存 ``content_raw``）；
2. **模块映射**：条款归到报告模块 A1..C5（顺序求值、首命中生效）；归不上的进 ``unmapped_rows``
   ——这是"有条款没归到模块"的报警，必须人工复核而不是忽略；
3. **关键项**：由清单自带「关键项」列或配置的关键词表决定，**平台不臆造**。

导入是**幂等**的：同一份检查表重复导入得到相同 ``checksum``，调用方据此判定"无需新建版本"。
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from docx import Document

from .models import ChecklistItem, ChecklistSection

logger = logging.getLogger(__name__)

DEFAULT_IMPORT_MAP = "rules/checklist_import_map.yaml"

#: 表头识别：列名 → 内部字段。检查表的列名可能有多余空格，比较时统一 strip
HEADER_ALIASES: dict[str, str] = {
    "检查域": "domain",
    "一级分类": "l1",
    "二级分类": "l2",
    "检查内容": "content",
    "检查类别": "category",
    "关键项": "key",
}

#: 「二级分类」里的占位符，视为空
L2_PLACEHOLDERS = {"", "/", "—", "-", "N/A"}

#: 「关键项」列的取值，命中即视为关键项
KEY_MARKERS = ("K", "是", "关键", "√", "✓")


def _package_root() -> Path:
    """``opensca_scanner/`` 包根目录（规则与模板都挂在它下面）。"""
    return Path(__file__).resolve().parents[2]


def default_import_map_path() -> Path:
    """默认导入映射路径。"""
    return _package_root() / DEFAULT_IMPORT_MAP


def load_import_mapping(path: str | Path | None = None) -> dict[str, Any]:
    """加载导入映射；文件缺失或格式非法时返回空字典并记日志。"""
    target = Path(path) if path else default_import_map_path()
    if not target.exists():
        logger.warning("导入映射不存在: %s", target)
        return {}
    try:
        with open(target, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except (yaml.YAMLError, OSError) as exc:
        logger.warning("导入映射加载失败 %s: %s", target, exc)
        return {}
    return data if isinstance(data, dict) else {}


def _as_list(value: Any) -> list[str]:
    """把标量或列表统一成字符串列表。"""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]


@dataclass
class ImportResult:
    """导入结果。调用方据 ``checksum`` 判幂等、据 ``unmapped_rows`` 判映射是否需要补规则。"""

    items: list[ChecklistItem] = field(default_factory=list)
    columns: dict[str, int] = field(default_factory=dict)
    """表头字段 → 列下标（便于排查"列名对不上"）。"""
    source_rows: int = 0
    terminology_hits: dict[str, int] = field(default_factory=dict)
    unmapped_rows: list[int] = field(default_factory=list)
    """未能归到模块的条款在源表中的序号（1 基）。非空即需补映射规则。"""
    key_items: list[str] = field(default_factory=list)
    modules: dict[str, int] = field(default_factory=dict)
    sections: dict[str, int] = field(default_factory=dict)
    checksum: str = ""
    auto_bound: dict[str, str] = field(default_factory=dict)
    """条款号 → 自动回填规则码（本次真正绑定的，未绑定的条款不在其中）。"""
    auto_rules_status: str = ""
    """绑定表状态（如“建议稿”）。**不是**装饰信息：未确认的绑定不应被当成既定规则。"""
    unbound_rules: list[str] = field(default_factory=list)
    """注册表里有、但没有任何条款绑定的规则码（可能是遗漏，也可能是有意不绑）。"""
    binding_problems: list[str] = field(default_factory=list)
    """绑定本身的问题（条款号不存在 / 条款文本与预期关键词不符）。非空即需复核。"""
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """导入是否可用：有条款、全部归到模块，且绑定校验通过。"""
        return bool(self.items) and not self.unmapped_rows and not self.binding_problems


def apply_terminology(text: str, terminology: list[Any]) -> tuple[str, dict[str, int]]:
    """按替换表做去领域化，返回（替换后文本, 命中的原文词 → 次数）。

    顺序敏感：调用方给的顺序即执行顺序（长模式在前），否则 ``民航领域数据`` 会被
    ``民航领域`` 先吃掉一半。
    """
    hits: dict[str, int] = {}
    result = text
    for entry in terminology:
        pair = _as_list(entry)
        if len(pair) != 2:  # 配置写错时跳过，不让整份导入失败
            logger.warning("术语替换项格式错误（需 [原文, 新词]）: %s", entry)
            continue
        source, target = pair
        if source and source in result:
            hits[source] = hits.get(source, 0) + result.count(source)
            result = result.replace(source, target)
    return result, hits


def match_module(row: dict[str, str], rules: list[dict[str, Any]]) -> str:
    """按规则表求模块；首命中生效，未命中返回空串。

    Args:
        row: 含 ``domain`` / ``l1`` / ``l2`` / ``content_raw`` 的行
        rules: 映射规则列表（顺序即优先级）

    Returns:
        模块名（如 ``A2``）或空串
    """
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        module = str(rule.get("module") or "")
        if not module:
            continue
        domain = _as_list(rule.get("domain"))
        if domain and row.get("domain", "") not in domain:
            continue
        l1 = _as_list(rule.get("l1"))
        if l1 and row.get("l1", "") not in l1:
            continue
        l2 = _as_list(rule.get("l2"))
        if l2 and row.get("l2", "") not in l2:
            continue
        keywords = _as_list(rule.get("content_any"))
        if keywords and not any(word in row.get("content_raw", "") for word in keywords):
            continue
        return module
    return ""


def _detect_columns(header: list[str]) -> dict[str, int]:
    """表头 → 列下标。未识别的列不报错（检查表可能多出「情况说明」「检查结果」等列）。"""
    columns: dict[str, int] = {}
    for index, cell in enumerate(header):
        name = cell.strip()
        field_name = HEADER_ALIASES.get(name)
        if field_name and field_name not in columns:
            columns[field_name] = index
    return columns


def _read_rows(table) -> tuple[list[str], list[list[str]]]:
    """读表：返回（表头, 数据行）。表头取第一行。"""
    header = [cell.text.strip() for cell in table.rows[0].cells]
    rows: list[list[str]] = []
    for row in table.rows[1:]:
        cells = [cell.text.strip() for cell in row.cells]
        if any(cells):
            rows.append(cells)
    return header, rows


def find_checklist_table(document) -> Any:
    """在 docx 里找检查表：取第一张"表头含 检查内容 列"的表。"""
    for table in document.tables:
        if not table.rows:
            continue
        header = [cell.text.strip() for cell in table.rows[0].cells]
        if "检查内容" in header:
            return table
    return None


def import_checklist_docx(
    path: str | Path,
    *,
    mapping: dict[str, Any] | None = None,
    mapping_path: str | Path | None = None,
) -> ImportResult:
    """导入检查表 docx。

    Args:
        path: 检查表文件路径
        mapping: 已加载的映射（优先）；为空则从 ``mapping_path`` 或默认位置加载
        mapping_path: 映射文件路径

    Returns:
        :class:`ImportResult`

    Raises:
        FileNotFoundError: 检查表文件不存在
        ValueError: 文件里找不到检查表（表头缺「检查内容」列）
    """
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"检查表文件不存在: {source}")
    config = mapping if mapping is not None else load_import_mapping(mapping_path)

    document = Document(str(source))
    table = find_checklist_table(document)
    if table is None:
        raise ValueError(f"未找到检查表：{source} 的表头里没有「检查内容」列")

    header, rows = _read_rows(table)
    columns = _detect_columns(header)
    missing = [name for name in ("domain", "l1", "content") if name not in columns]
    if missing:
        raise ValueError(f"检查表表头缺必需列（{missing}），实际表头: {header}")

    # 注意：术语表是「二元组列表」，不能走 _as_list（那会把每个二元组转成字符串）
    terminology = config.get("terminology") or []
    rules = [rule for rule in (config.get("modules") or []) if isinstance(rule, dict)]
    key_config = config.get("key_items") or {}
    key_keywords = _as_list(key_config.get("content_any"))
    key_column_name = str(key_config.get("column") or "关键项")
    bindings, binding_problems = _load_auto_rules(config.get("auto_rules"))
    auto_rules_status = str(config.get("auto_rules_status") or "")

    result = ImportResult(columns=columns, source_rows=len(rows),
                          auto_rules_status=auto_rules_status)
    result.binding_problems.extend(binding_problems)
    counters: dict[str, int] = {}
    contents: list[str] = []
    drafts: list[dict[str, Any]] = []

    for offset, cells in enumerate(rows, start=1):
        # 显式绑定 cells：闭包默认捕获变量本身，一旦循环推进就会读到下一行（B023）
        def cell(field_name: str, cells: list[str] = cells) -> str:
            index = columns.get(field_name)
            return cells[index] if index is not None and index < len(cells) else ""

        raw = cell("content")
        if not raw:
            continue
        l2_raw = cell("l2")
        row = {
            "domain": cell("domain"),
            "l1": cell("l1"),
            "l2": "" if l2_raw in L2_PLACEHOLDERS else l2_raw,
            "content_raw": raw,
            "category": cell("category"),
        }
        content, hits = apply_terminology(raw, terminology)

        # 模块映射用**原表值**：映射规则是按检查表原文写的（去领域化后的词可能不再命中）
        module = match_module(row, rules)
        if not module:
            result.unmapped_rows.append(offset)

        # 分组名（检查域/一级/二级分类）也要去领域化：报告的分组列与界面树直接用它们，
        # 只清正文会出现"正文写供应商、分组列还写供应链厂商"两套叫法
        # （真实 105 条导入验证时逮到，6 个分组名中招）。
        for dim in ("domain", "l1", "l2"):
            row[dim], field_hits = apply_terminology(row[dim], terminology)
            for word, count in field_hits.items():
                hits[word] = hits.get(word, 0) + count

        for word, count in hits.items():
            result.terminology_hits[word] = result.terminology_hits.get(word, 0) + count

        counters[module] = counters.get(module, 0) + 1
        item_no = f"{module or 'X'}-{counters[module]}"

        # 关键项：清单列优先（清单没标注就按配置的关键词表；两者皆无则为 False）
        key_marked = False
        raw_key = cells[columns["key"]].strip() if "key" in columns else ""
        if raw_key:
            key_marked = any(marker in raw_key for marker in KEY_MARKERS)
        elif key_keywords:
            key_marked = any(word in raw for word in key_keywords)
        if key_marked:
            result.key_items.append(item_no)

        drafts.append({
            "item_id": item_no,
            "section": row["domain"],
            "l1": row["l1"],
            "l2": row["l2"],
            "content": content,
            "content_raw": raw,
            "key_item": key_marked,
            "category": row["category"],
            "module": module,
        })
        contents.append(f"{module}|{row['domain']}|{row['l1']}|{row['l2']}|{content}")

    result.items.extend(_build_items(drafts, bindings, result))
    result.checksum = hashlib.sha256("\n".join(contents).encode("utf-8")).hexdigest()[:16]
    result.sections = _count_by(result.items, "section")
    result.modules = _count_by(result.items, "module")

    if key_column_name and "key" not in columns:
        result.notes.append(
            f"清单没有「{key_column_name}」列，本次关键项标注为空"
            + ("（已按配置关键词表标注）" if key_keywords else "（平台不臆造关键项）")
        )
    if result.unmapped_rows:
        result.notes.append(
            f"{len(result.unmapped_rows)} 条未归到模块（源表序号 {result.unmapped_rows[:10]}），"
            "需在 checklist_import_map.yaml 的 modules 段补规则"
        )
    if result.auto_bound:
        result.notes.append(
            f"自动回填已绑定 {len(result.auto_bound)} 条："
            + "、".join(f"{item}={rule}" for item, rule in result.auto_bound.items())
        )
    if result.unbound_rules:
        result.notes.append(
            "注册表里有、但没有任何条款绑定的规则（有意留白可忽略）: "
            + "、".join(result.unbound_rules)
        )
    if result.binding_problems:
        result.notes.append(
            f"绑定校验未通过 {len(result.binding_problems)} 项：" + "；".join(result.binding_problems[:3])
        )
    logger.info(
        "检查表导入完成：%d 条，模块 %s，未归模块 %d 条，checksum=%s",
        len(result.items), result.modules, len(result.unmapped_rows), result.checksum,
    )
    return result


def _load_auto_rules(config: Any) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """解析「条款 → 自动回填规则」绑定表（见 import map 的 ``auto_rules`` 段）。

    规则码必须存在于规则注册表：不在注册表里的码一律报错，否则绑定会变成
    "看起来配了、实际不生效"的死配置。

    Args:
        config: ``auto_rules`` 段原始内容

    Returns:
        ``(条款号 → 绑定, 问题列表)``
    """
    from .autofill import RULES

    bindings: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for entry in config or []:
        if not isinstance(entry, dict):
            problems.append(f"auto_rules 条目必须是映射，实际是 {type(entry).__name__}")
            continue
        item_id = str(entry.get("item") or "").strip()
        rule = str(entry.get("rule") or "").strip()
        if not item_id or not rule:
            problems.append(f"auto_rules 条目缺 item 或 rule: {entry}")
            continue
        if item_id in bindings:
            problems.append(f"auto_rules 中条款号 {item_id} 重复绑定")
            continue
        if rule not in RULES:
            problems.append(f"{item_id} 绑定了不存在的规则码 {rule}")
            continue
        bindings[item_id] = {
            "rule": rule,
            "expect": [str(word) for word in _as_list(entry.get("expect"))],
            "why": str(entry.get("why") or ""),
        }
    return bindings, problems


def _build_items(
    drafts: list[dict[str, Any]],
    bindings: dict[str, dict[str, Any]],
    result: ImportResult,
) -> list[ChecklistItem]:
    """装配条款对象，并逐条校验绑定与条款文本是否对得上。

    为什么要校验 ``expect``：条款号是位置产物（``模块-序号``），检查表增删一条就会
    整体漂移。只按条款号绑定的话，改版后机器会静默地把判定挂到错的条款上——
    宁可报错让人复核，也不要"看起来在工作"的错误绑定。

    Args:
        drafts: 第一遍扫表得到的条款字段
        bindings: :func:`_load_auto_rules` 的结果
        result: 导入结果（绑定问题与分布写回这里）

    Returns:
        条款列表（已按校验通过的绑定设置 ``auto_rule``）
    """
    from .autofill import RULES

    bound: dict[str, str] = {}
    for draft in drafts:
        binding = bindings.get(draft["item_id"])
        if binding is None:
            continue
        missing = [word for word in binding["expect"] if word not in draft["content"]]
        if missing:
            result.binding_problems.append(
                f"{draft['item_id']} 绑定规则 {binding['rule']} 与条款文本不符"
                f"（缺少关键词 {missing}）——检查表可能已改版，请复核 auto_rules"
            )
            continue
        bound[draft["item_id"]] = binding["rule"]

    absent = sorted(set(bindings) - {draft["item_id"] for draft in drafts})
    if absent:
        # 只告警不报错：导入「不含这些条款的另一张检查表」是正常用法，
        # 而真正的危险（条款号还在、文本却变了）由上面的 expect 校验拦住。
        result.notes.append(
            f"绑定表里有 {len(absent)} 个条款号在本次检查表中不存在（若导入的是完整检查表则需复核）: "
            + "、".join(absent)
        )

    result.auto_bound = dict(sorted(bound.items()))
    result.unbound_rules = sorted(set(RULES) - set(bound.values()))
    return [ChecklistItem(**draft, auto_rule=bound.get(draft["item_id"], "")) for draft in drafts]


#: 「关键项」列的取值，命中即视为关键项
KEY_MARKERS = ("K", "是", "关键", "√", "✓")

#: 分组路径的层级分隔符。
SECTION_SEPARATOR = "/"


def encode_section_segment(name: str) -> str:
    """把分组节点名编码成路径片段（转义 ``%`` 与 ``/``）。

    为什么必须转义：检查表里**真有含斜杠的分类名**（如「总体方针/策略」），
    而物化路径用 ``/`` 分层——不转义就会把一层拆成两层，父节点找不着、
    父子关系被数据本身冲断（这个 bug 是真实 105 条检查表验证时逮到的，
    合成 fixture 里没有这种名字，单测抓不到）。

    DB 里 ``name`` 存原名（人看的）、``path`` 存编码后的技术键，两者不混。
    """
    return str(name).strip().replace("%", "%25").replace(SECTION_SEPARATOR, "%2F")


def section_path(*parts: str) -> str:
    """把「检查域 / 一级分类 / 二级分类」拼成物化路径（空段忽略）。

    条款的落点与分组树的 path 必须用**同一个函数**算：分两处写就会漂。
    """
    segments = [encode_section_segment(part) for part in parts if part and str(part).strip()]
    return SECTION_SEPARATOR.join(segments)


def build_section_tree(items: list[ChecklistItem]) -> list[ChecklistSection]:
    """把扁平条款投影成分组树（落 ``checklist_section`` 用）。

    为什么要“由条款反向生成”而不是让检查表直接给树：检查表只有「检查域/一级分类/
    二级分类」三列，而且同一个二级分类会在多行里重复出现；树是这三列的**去重投影**。
    由条款生成能保证“树里的路径与条款的归属永远一致”——两份数据源才会漂移。

    顺序：按条款在检查表里首次出现的顺序（父节点先于子节点），因此树序与报告一致；
    ``item_count`` 按**子树**统计（父节点含全部子节点条款数），界面上的“该域共 N 条”直接用它。

    Args:
        items: 条款（顺序即检查表原顺序）

    Returns:
        扁平的分组树（父节点在子节点之前），可直接按顺序落库
    """
    first_seen: dict[str, int] = {}
    counts: dict[str, int] = {}
    names: dict[str, str] = {}
    parents: dict[str, str] = {}

    for item in items:
        labels = [str(part).strip() for part in (item.section, item.l1, item.l2)
                  if part and str(part).strip()]
        segments = [encode_section_segment(label) for label in labels]
        for level, name in enumerate(labels, start=1):
            # 显式拼前缀，不靠 rsplit：节点名里可能含分隔符（见 encode_section_segment）
            path = SECTION_SEPARATOR.join(segments[:level])
            if path not in first_seen:
                first_seen[path] = len(first_seen) + 1
                names[path] = name
                parents[path] = SECTION_SEPARATOR.join(segments[:level - 1])
            counts[path] = counts.get(path, 0) + 1

    return [
        ChecklistSection(
            path=path,
            name=names[path],
            level=path.count(SECTION_SEPARATOR) + 1,
            parent_path=parents[path],
            sort_order=index,
            item_count=counts[path],
        )
        for path, index in sorted(first_seen.items(), key=lambda pair: pair[1])
    ]


def _count_by(items: list[ChecklistItem], attribute: str) -> dict[str, int]:
    """按属性计数（模块/检查域分布）。"""
    counter: dict[str, int] = {}
    for item in items:
        key = str(getattr(item, attribute, "") or "未分类")
        counter[key] = counter.get(key, 0) + 1
    return counter
