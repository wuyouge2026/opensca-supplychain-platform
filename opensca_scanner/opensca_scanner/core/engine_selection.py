"""扫描引擎可勾选（per-engine selection）的单一事实源。

背景：``EngineStage.should_run()`` 原先只看「环境是否具备」（例如
``bool(engine.trivy_path)``），用户无法选择本次要跑哪些引擎。请求里新增可选的
``enabled_engines`` 字段后，合法值、校验与错误文案必须只有一份定义——否则
scanner 的 HTTP 层、内部任务模型与 ``ScanEngine`` 会各写一遍名单，改一处漏两处。

契约（见 docs/superpowers/specs/2026-12-14-per-engine-selection-design.md）：

- **缺省 / None**：全部引擎按现有逻辑跑，零行为变化（向后兼容所有老调用方）
- **空数组 []**：拒绝（"一个引擎都不跑"不是有效扫描，静默跑全量才是欺骗）
- **未知引擎名**：拒绝并列出合法值（不静默忽略——否则界面勾了没生效）

``guarddog`` 虽在 ``supported_engines`` 里声明，但没有 Stage，因此**不在**本名单：
给它加勾选只会做出一个"勾了也不跑"的假开关。
"""

from __future__ import annotations

from collections.abc import Iterable

#: 有独立 Stage、可通过 ``enabled_engines`` 选择的引擎（顺序即界面展示顺序）。
SELECTABLE_ENGINES: tuple[str, ...] = (
    "trivy",
    "semgrep",
    "depreach",
    "osvscanner",
    "dast",
    "provenance",
    "code_clone",
    "zizmor",
)

#: 报错时展示的合法值串（与服务端/前端同一份名单）。
LEGAL_ENGINES_TEXT = ", ".join(SELECTABLE_ENGINES)


class InvalidEngineSelectionError(ValueError):
    """``enabled_engines`` 不满足契约（空数组或含未知引擎名）。

    继承 ``ValueError``：Pydantic 字段校验器只需要 ``ValueError`` 就能把它变成
    请求校验错误；调用方（HTTP 层）再按契约转成 400 与可读文案。
    """


def normalize_engine_names(value: Iterable[str]) -> list[str]:
    """去掉首尾空白、丢弃空串并按出现顺序去重（不做合法性判断）。"""
    names: list[str] = []
    for raw in value:
        name = str(raw).strip()
        if name and name not in names:
            names.append(name)
    return names


def format_engine_selection_error(value: Iterable[str] | None) -> str:
    """返回 ``enabled_engines`` 不合法的可读原因（合法时返回空串）。

    单独抽出来的原因：HTTP 层要在不抛异常的路径上生成同一段文案（例如把
    Pydantic 的校验错误转成 400 detail），不能让两条路径各写一份措辞。

    Args:
        value: 请求里的原始引擎列表（``None`` 视为未传）

    Returns:
        错误文案；``value`` 合法（含 ``None``）时返回 ``""``
    """
    if value is None:
        return ""
    names = normalize_engine_names(value)
    if not names:
        return (
            "enabled_engines 不能为空数组：一次扫描至少要跑一个引擎；"
            f"可选值：{LEGAL_ENGINES_TEXT}"
        )
    unknown = [name for name in names if name not in SELECTABLE_ENGINES]
    if unknown:
        return (
            f"未知的扫描引擎：{', '.join(unknown)}；可选值：{LEGAL_ENGINES_TEXT}"
        )
    return ""


def validate_enabled_engines(value: Iterable[str] | None) -> list[str] | None:
    """校验并规范化 ``enabled_engines``。

    Args:
        value: 请求里的原始引擎列表（``None`` 表示未传 = 全部引擎）

    Returns:
        规范化后的列表；``value`` 为 ``None`` 时原样返回 ``None``（调用方据此
        保留"未指定"语义，绝不能替换成"全量列表"）

    Raises:
        InvalidEngineSelectionError: 空数组或含未知引擎名（文案会列出合法值）
    """
    if value is None:
        return None
    reason = format_engine_selection_error(value)
    if reason:
        raise InvalidEngineSelectionError(reason)
    return normalize_engine_names(value)
