"""映射清单（``checklist_template.map.yaml``）的加载与校验。

映射清单是**模板的伴生契约**：模板负责版式，清单负责「版式 ↔ 数据」的绑定与取值口径。
生成器只依赖清单，不依赖模板内的表格位置序号——因此模板改版只需改清单并跑回归，
不需要改代码（这是把"报告结构变更"从改代码降级为改配置的关键）。
"""

from __future__ import annotations

import copy
import logging
from pathlib import Path
from typing import Any

import yaml

from .models import MARKS
from .scoring import DEFAULT_THRESHOLDS

logger = logging.getLogger(__name__)

#: 清单与模板的默认位置（随包分发）
DEFAULT_TEMPLATE = "templates/docx/checklist_template.docx"
DEFAULT_MANIFEST = "rules/checklist_template.map.yaml"


def _package_root() -> Path:
    """``opensca_scanner/`` 包根目录（模板与规则都挂在它下面）。"""
    return Path(__file__).resolve().parents[2]


def default_template_path() -> Path:
    """默认报告模板路径。"""
    return _package_root() / DEFAULT_TEMPLATE


def default_manifest_path() -> Path:
    """默认映射清单路径。"""
    return _package_root() / DEFAULT_MANIFEST


def load_manifest(path: str | Path | None = None) -> dict[str, Any]:
    """加载映射清单。

    Args:
        path: 清单路径；为空则用默认位置

    Returns:
        清单字典；文件不存在或格式非法时返回空字典并记日志（由调用方决定是否降级）
    """
    target = Path(path) if path else default_manifest_path()
    if not target.exists():
        logger.warning("映射清单不存在: %s", target)
        return {}
    try:
        with open(target, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except (yaml.YAMLError, OSError) as exc:
        logger.warning("映射清单加载失败 %s: %s", target, exc)
        return {}
    if not isinstance(data, dict):
        logger.warning("映射清单格式非法（顶层不是映射）: %s", target)
        return {}
    return data


def resolve_template_path(manifest: dict[str, Any], override: str | Path | None = None) -> Path:
    """按清单里的 ``template`` 字段解析模板路径（支持调用方覆盖）。"""
    if override:
        return Path(override)
    name = str(manifest.get("template") or Path(DEFAULT_TEMPLATE).name)
    candidate = _package_root() / Path(DEFAULT_TEMPLATE).parent / name
    if candidate.exists():
        return candidate
    return default_template_path()


def thresholds_from_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """把清单 ``rules`` 段映射成引擎阈值；缺项回落到引擎默认值。

    为什么需要这一步：清单里的阈值若只是"给人看的注释"，实际判定用的是代码默认值，
    两者一旦漂移就会出现"报告写着 A 口径、引擎按 B 口径算"的静默错误。
    """
    thresholds = copy.deepcopy(DEFAULT_THRESHOLDS)
    rules = manifest.get("rules") or {}
    pass_rules = rules.get("pass") or {}
    if "coverage_threshold" in pass_rules:
        thresholds["coverage_min"] = float(pass_rules["coverage_threshold"])
    if isinstance(pass_rules.get("grade_bands"), dict):
        thresholds["grade_bands"].update(pass_rules["grade_bands"])
    maturity = (rules.get("maturity") or {}).get("thresholds") or {}
    if "advanced" in maturity:
        thresholds["maturity"]["advanced"] = float(maturity["advanced"])
    if "enhanced" in maturity:
        thresholds["maturity"]["enhanced"] = float(maturity["enhanced"])
    exemption = (rules.get("exemption") or {}).get("max_ratio_for_pass")
    if exemption is not None:
        thresholds["exemption_max_for_pass"] = float(exemption)
    return thresholds

def _dig(context: dict[str, Any], dotted: str) -> Any:
    """按 ``a.b.c`` 取值；任一层缺失返回 ``None``。"""
    current: Any = context
    for part in dotted.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    """清单自身的结构校验；返回问题列表（空列表 = 通过）。"""
    problems: list[str] = []
    if not manifest:
        return ["映射清单为空或未加载"]
    for key in ("template", "template_version", "engine", "required_roots", "enums"):
        if key not in manifest:
            problems.append(f"清单缺少必备字段: {key}")
    roots = manifest.get("required_roots")
    if roots is not None and not isinstance(roots, list):
        problems.append("required_roots 必须是列表")
    if manifest.get("engine") not in (None, "docxtpl"):
        problems.append(f"不支持的渲染引擎: {manifest.get('engine')}")
    enums = manifest.get("enums") or {}
    for table_key, entry in (manifest.get("tables") or {}).items():
        if not isinstance(entry, dict):
            continue
        for field, value in entry.items():
            if not field.endswith("_enum"):
                continue
            column = field[: -len("_enum")]
            columns = entry.get("columns") or []
            if column not in columns:
                problems.append(f"{table_key}: {field} 指向的列 '{column}' 不在 columns 中")
            if value not in enums:
                problems.append(f"{table_key}: 引用了未定义的枚举 '{value}'")
    return problems


def validate_context(
    manifest: dict[str, Any],
    context: dict[str, Any],
    *,
    strict: bool = True,
) -> list[str]:
    """渲染前校验上下文；返回问题列表（空列表 = 通过）。

    两类检查：
    1. **缺键**：清单声明的根键必须齐备（缺数据却渲染出空报告是最难发现的错误）；
    2. **枚举越界**：声明了 ``*_enum`` 的列，每行取值必须**命中且只命中一个**枚举值——
       既挡住拼错的取值，也挡住"把选项拼成一整行 □/■"的旧写法（R3 要求单值）。

    Args:
        manifest: 映射清单
        context: 渲染上下文
        strict: 为 ``True`` 时缺键记问题；为 ``False`` 时只记枚举问题
    """
    problems: list[str] = []
    if not manifest:
        return ["映射清单为空，无法校验"]

    if strict:
        for root in manifest.get("required_roots") or []:
            if not isinstance(root, str) or not root:
                continue
            head = root.split(".", 1)[0]
            if head not in context:
                problems.append(f"缺少根键: {head}")

    enums = manifest.get("enums") or {}

    def enum_values(name: str) -> list[str]:
        values = enums.get(name) or []
        return [str(item) for item in values]

    def match_enum(text: str, allowed: list[str], after: str = "") -> list[str]:
        """枚举匹配：**去掉前导标记后必须与某个枚举值完全相等**。

        为什么不用子串匹配：``通过`` 是 ``不通过`` 的子串，子串匹配会同时命中两项，
        于是既漏掉"取值为空/乱写"，也漏掉"整行勾选"（``□ 通过 □ 不通过``）这类错误；
        而 ``■ 通过`` 这类带标记的单值又必须放行。去标记 + 全等能同时满足两者。

        Args:
            text: 待校验文本
            allowed: 允许的枚举值
            after: 句内标记（如 ``等级：``）；给定时只校验标记之后的部分

        Returns:
            命中的枚举值列表；空列表或多项都视为不合法
        """
        candidate = text
        if after:
            if after not in text:
                return []
            candidate = text.rsplit(after, 1)[1]
        candidate = candidate.strip()
        while candidate[:1] and candidate[0] in MARKS:
            candidate = candidate[1:].strip()
        return [item for item in allowed if candidate == item]

    # 单值字段上的枚举（形如 fields 里声明 enum，或清单 scalars 声明）
    scalar_enums = manifest.get("scalar_enums") or {}
    for dotted, declaration in scalar_enums.items():
        if isinstance(declaration, dict):
            enum_name = str(declaration.get("enum", ""))
            after = str(declaration.get("after", "") or "")
        else:
            enum_name, after = str(declaration), ""
        value = _dig(context, dotted)
        if value is None:
            continue
        hits = match_enum(str(value), enum_values(enum_name), after)
        if len(hits) != 1:
            problems.append(
                f"{dotted}: 取值需为单个枚举值（{enum_name}），实测命中 {hits or '无'}"
            )

    # 表格列上的枚举
    for table_key, entry in (manifest.get("tables") or {}).items():
        if not isinstance(entry, dict):
            continue
        rows = context.get(table_key)
        if not isinstance(rows, list):
            continue
        for field, enum_name in entry.items():
            if not field.endswith("_enum"):
                continue
            column = field[: -len("_enum")]
            allowed = enum_values(str(enum_name))
            if not allowed:
                continue
            for index, row in enumerate(rows):
                if not isinstance(row, dict) or column not in row:
                    continue
                text = str(row[column])
                hits = match_enum(text, allowed)
                if len(hits) != 1:
                    problems.append(
                        f"{table_key}[{index}].{column}: 取值需命中且只命中一个枚举"
                        f" '{enum_name}'，实测命中 {hits or '无'}"
                    )
                    break  # 每张表只报第一处，避免刷屏
    return problems
