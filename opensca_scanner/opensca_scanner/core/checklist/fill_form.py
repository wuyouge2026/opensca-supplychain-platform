"""填写表（CSV）的导出与导回——把"人员填写"这一环做成可传递的文件。

用途（免前端的填写闭环）::

    导出填写表  →  人工在 Excel/表格里填「人工判定 / 情况说明 / 证据简述」  →  导回  →  合成报告

为什么是 CSV 而不是自建表单界面：填写人是评估人而不是被评估方，人数少、可离线、
要留痕，CSV 是最小摩擦的载体；而**同一套导出/导回逻辑将来直接被前端页面复用**
（前端只是把 CSV 换成 HTTP 读写同一个 :class:`~.models.ItemResponse`）。

三条设计约束：

1. **条款号（``item_id``）是唯一连接键**，导回时以检查表导入结果为准，
   表里出现检查表中没有的条款号一律报错而不是静默丢弃——静默丢弃等于把
   填好的判定扔了。
2. **列名带中文**（评估人直接看），解析用列名而不是列序号，因此列可以调序、
   可以多出无关列（如统计列）。
3. **纯标记（``—`` / ``-`` / ``■`` 单字符）视为未填**，而不是解析成某个判定：
   不替填写人猜意图。
"""

from __future__ import annotations

import csv
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import MARKS, ChecklistItem, ItemResponse, Verdict

logger = logging.getLogger(__name__)

#: 填写表列定义：``(字段名, 中文列名)``。中文列名是导入解析的依据。
FILL_COLUMNS: tuple[tuple[str, str], ...] = (
    ("item_id", "条款号"),
    ("section", "检查域"),
    ("l1", "一级分类"),
    ("l2", "二级分类"),
    ("content", "检查内容"),
    ("key_item", "关键项"),
    ("machine_verdict", "技术检测结论"),
    ("machine_evidence", "技术检测依据"),
    ("manual_verdict", "人工判定"),
    ("note", "情况说明"),
    ("evidence", "证据简述"),
)

#: 必须存在的列（缺任一列即无法导回）
REQUIRED_COLUMNS: tuple[str, ...] = ("条款号", "人工判定")

#: 可接受的判定写法 → 枚举（除中文标签外，兼容枚举名）
_VERDICT_ALIASES: dict[str, Verdict] = {
    **{verdict.value: verdict for verdict in Verdict},
    **{verdict.name: verdict for verdict in Verdict},
}

#: 判定列的填写提示（导出时写进「填写说明」，也在导回报错信息里回显）
VERDICT_HINT = "符合 / 部分符合 / 不符合 / 未评估 / 不适用（留空 = 未评估）"


@dataclass
class FillImportResult:
    """导回结果。``errors`` 非空即**不可用于合成**（CLI 会直接退出，不产报告）。"""

    responses: dict[str, ItemResponse] = field(default_factory=dict)
    actor: str = ""
    filled: list[str] = field(default_factory=list)
    """人工给了判定的条款号。"""
    blank: list[str] = field(default_factory=list)
    """留空的条款号（按未评估处理，人工判定留 ``None`` 以便与实测消解）。"""
    missing: list[str] = field(default_factory=list)
    """检查表里有、填写表里没有的条款号。"""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    ignored_rows: int = 0
    """条款号为空的行数（多为表格末尾空行）。"""
    counts: dict[str, int] = field(default_factory=dict)
    """人工判定分布（值 → 条数）。"""
    encoding: str = "utf-8-sig"

    @property
    def ok(self) -> bool:
        """是否可用于合成：无错误且有条款号被识别。"""
        return not self.errors and bool(self.responses)

    @property
    def summary(self) -> str:
        """一行式摘要（CLI 直接打印）。"""
        parts = [f"已填 {len(self.filled)} 项", f"留空 {len(self.blank)} 项"]
        if self.missing:
            parts.append(f"表内缺失 {len(self.missing)} 项")
        if self.ignored_rows:
            parts.append(f"忽略空行 {self.ignored_rows} 行")
        if self.errors:
            parts.append(f"**错误 {len(self.errors)} 项**")
        if self.warnings:
            parts.append(f"告警 {len(self.warnings)} 项")
        return "，".join(parts)


# ── 导出 ────────────────────────────────────────────────────────────────


def export_fill_form(
    items: Iterable[ChecklistItem],
    output: str | Path,
    *,
    responses: dict[str, ItemResponse] | None = None,
) -> Path:
    """导出填写表（UTF-8 BOM，Excel 双击即可正确显示中文）。

    已有人工填写的应答会被一并导出，因此"导出 → 填写 → 导回 → 再导出"是**可续填**的：
    再次导出的表里保留上一次填的内容，不会把已填的抹掉。

    Args:
        items: 条款（顺序即检查表原顺序）
        output: 输出 CSV 路径
        responses: 既有应答（含自动回填结果与人工填写），可为 ``None``

    Returns:
        输出文件路径
    """
    rows = list(items)
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = responses or {}

    with target.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([title for _, title in FILL_COLUMNS])
        for item in rows:
            response = existing.get(item.item_id)
            writer.writerow([
                item.item_id,
                item.section,
                item.l1,
                item.l2,
                _oneline(item.content),
                "【K】" if item.key_item else "",
                response.machine_verdict.value if response and response.machine_verdict else "",
                _oneline(response.machine_evidence) if response else "",
                response.manual_verdict.value if response and response.manual_verdict else "",
                _oneline(response.note) if response else "",
                _oneline(response.evidence) if response else "",
            ])
    logger.info("填写表已导出: %s（%d 条）", target, len(rows))
    return target


def export_instructions(output: str | Path) -> Path:
    """导出填写说明（Markdown，随填写表一起发给评估人）。"""
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "\n".join([
            "# 检查表填写说明",
            "",
            "## 怎么用",
            "",
            "1. 用 Excel / WPS 打开 `fill-form.csv`（UTF-8，已带 BOM，中文不会乱码）；",
            "2. **只填最后三列**：「人工判定」「情况说明」「证据简述」；",
            "3. 保存为 CSV（不要另存为 xlsx，导回只认 CSV）后交回。",
            "",
            "## 判定取值",
            "",
            f"- 可选值：{VERDICT_HINT}；",
            "- **拿不准就留空**：留空按「未评估」处理，并会在报告里计入待补材料；",
            "  留空与「不符合」是两件事，不要为了凑数把没核验的写成不符合；",
            "- 「不适用」要慎用：它会把该条款从评分分母里去掉，需在情况说明里写清理由；",
            "- 「技术检测结论」是平台扫描的实测结果，**不要修改**（改了也不生效，导回时以检查表为准）；",
            "  人工判定与实测不一致时，报告按「取更严一方」处理并标注冲突。",
            "",
            "## 其他列",
            "",
            "- 「情况说明」：为什么这么判，一两句即可；",
            "- 「证据简述」：制度/记录/报告的名称与编号（不要求附文件，但报告里会回显）；",
            "- 「条款号 / 检查域 / 检查内容 / 关键项」是只读信息，请勿改（改了也不生效）；",
            "- 新增行、删除行都不会生效：条款集合以检查表为准。",
            "",
        ]),
        encoding="utf-8",
    )
    logger.info("填写说明已导出: %s", target)
    return target


# ── 导回 ────────────────────────────────────────────────────────────────


def import_fill_form(
    path: str | Path,
    items: Iterable[ChecklistItem],
    *,
    actor: str = "",
) -> FillImportResult:
    """导回填写表，产出应答集合（含人工判定，待与实测消解）。

    Args:
        path: 填写表 CSV 路径
        items: 条款（检查表导入结果，作为条款号权威集合）
        actor: 填写人（写入每条应答的 ``actor``）

    Returns:
        :class:`FillImportResult`；``errors`` 非空时调用方**不应**继续合成

    Raises:
        FileNotFoundError: 填写表不存在
        ValueError: 缺必需列或表头无法解析
    """
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"填写表不存在: {source}")

    catalog = {item.item_id: item for item in items}
    result = FillImportResult(actor=actor)
    text, result.encoding = _read_text(source)
    reader = csv.DictReader(text.splitlines(keepends=True))

    columns = [_strip_bom(name).strip() for name in (reader.fieldnames or [])]
    missing_columns = [name for name in REQUIRED_COLUMNS if name not in columns]
    if missing_columns:
        raise ValueError(
            f"填写表缺少必需列 {missing_columns}；实际表头: {columns}。"
            f"请用 export_fill_form 导出的表填写。"
        )
    if reader.fieldnames is not None:
        reader.fieldnames = columns

    seen: set[str] = set()
    for offset, row in enumerate(reader, start=2):
        raw_id = str(row.get("条款号") or "").strip()
        if not raw_id:
            result.ignored_rows += 1
            continue
        item_id = _normalize_item_id(raw_id)
        if item_id not in catalog:
            result.errors.append(f"第 {offset} 行：条款号 `{raw_id}` 不在检查表中")
            continue
        if item_id in seen:
            result.errors.append(f"第 {offset} 行：条款号 `{item_id}` 重复")
            continue
        seen.add(item_id)

        note = _cell(row.get("情况说明"))
        evidence = _cell(row.get("证据简述"))
        raw_verdict = _cell(row.get("人工判定"))
        try:
            verdict = _parse_verdict(raw_verdict)
        except ValueError as exc:
            result.errors.append(f"第 {offset} 行（{item_id}）：{exc}")
            continue

        response = result.responses.get(item_id) or ItemResponse(item_id=item_id)
        response.manual_verdict = verdict
        response.note = note
        response.evidence = evidence
        response.actor = actor
        result.responses[item_id] = response

        if verdict is None:
            result.blank.append(item_id)
            if note or evidence:
                result.warnings.append(
                    f"{item_id}：填了说明/证据但没有判定，已按「未评估」处理"
                )
        else:
            result.filled.append(item_id)
            result.counts[verdict.value] = result.counts.get(verdict.value, 0) + 1

        _check_content(result, offset, item_id, row, catalog[item_id])

    result.missing = sorted(set(catalog) - seen)
    if result.missing:
        result.warnings.append(
            f"检查表有 {len(result.missing)} 条在填写表里找不到，按「未评估」处理："
            + "、".join(result.missing[:10])
            + ("…" if len(result.missing) > 10 else "")
        )
    logger.info("填写表已导回: %s（%s）", source, result.summary)
    return result


def merge_fills(
    responses: dict[str, ItemResponse],
    result: FillImportResult,
) -> dict[str, ItemResponse]:
    """把导回的人工填写内容合并到（已自动回填的）应答集合上。

    两条来源写的是同一个 :class:`~.models.ItemResponse`：机器只填 ``machine_*`` 字段，
    人工只填 ``manual_* / note / evidence``，因此合并不会互相覆盖；但**必须在**
    :func:`~.autofill.apply_autofill` 之后调用，否则人工填写会把机器字段挤掉。

    Args:
        responses: 既有应答（含机器判定），就地修改
        result: :func:`import_fill_form` 的导回结果

    Returns:
        同一个 ``responses`` 对象（便于链式调用）
    """
    for item_id, filled in result.responses.items():
        target = responses.get(item_id)
        if target is None:
            target = ItemResponse(item_id=item_id)
            responses[item_id] = target
        target.manual_verdict = filled.manual_verdict
        target.note = filled.note
        target.evidence = filled.evidence
        target.actor = filled.actor
    return responses


def _check_content(
    result: FillImportResult,
    offset: int,
    item_id: str,
    row: dict[str, Any],
    item: ChecklistItem,
) -> None:
    """比对表内「检查内容」与检查表条款文本。

    不一致不报错（不阻断），但**必须告警**：最常见的原因是拿着旧版检查表导出的
    填写表去填新模板，条款号相同而内容已经改了——此时判定会挂到错的条款上。
    """
    filled = _cell(row.get("检查内容"))
    if not filled or not item.content:
        return
    if _oneline(filled) == _oneline(item.content):
        return
    result.warnings.append(
        f"第 {offset} 行（{item_id}）：表内「检查内容」与检查表文本不一致，"
        f"可能是用旧版填写表填的（判定会按条款号挂载）"
    )


def _parse_verdict(text: str) -> Verdict | None:
    """解析人工判定单元格。

    - 空、或去掉标记后为空（如单独的 ``—`` / ``■``）→ ``None``（未填，按未评估处理）
    - 中文标签、枚举名、带标记写法（``■ 符合``）均可

    Raises:
        ValueError: 取值不在允许集合内（列出允许值与常见错因）
    """
    cleaned = _strip_marks(text)
    if not cleaned:
        return None
    if cleaned in _VERDICT_ALIASES:
        return _VERDICT_ALIASES[cleaned]
    raise ValueError(
        f"「人工判定」取值 `{text}` 无法识别，允许：{VERDICT_HINT}"
        f"（不要写数字分值或其他描述）"
    )


def _read_text(path: Path) -> tuple[str, str]:
    """读文本，UTF-8 优先、GB18030 兜底（Excel 另存 CSV 常见编码）。

    Returns:
        ``(文本, 实际使用的编码名)``
    """
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    raise ValueError(f"填写表编码无法识别（既不是 UTF-8 也不是 GB18030）: {path}")


def _cell(value: Any) -> str:
    """单元格取字符串（None → 空）。"""
    return "" if value is None else str(value).strip()


def _strip_marks(text: str) -> str:
    """去掉首尾的勾选标记与空白（与导入器的"去标记后全等"口径一致）。"""
    return str(text or "").strip().strip(MARKS).strip()


def _normalize_item_id(text: str) -> str:
    """规范化条款号：去空白、统一各类连字符（全角减号 / 短/长破折号）。"""
    cleaned = str(text).strip().replace("\u3000", "")
    for dash in ("－", "‐", "‑", "–", "—"):
        cleaned = cleaned.replace(dash, "-")
    return cleaned


def _oneline(text: str | None) -> str:
    """把多行文本压成单行（填写表里单元格换行会让 Excel 保存出意外）。"""
    return " ".join(str(text or "").split())


def _strip_bom(name: str) -> str:
    """去表头可能残留的 BOM（部分工具会把它写进第一列名）。"""
    return name.lstrip("\ufeff")
