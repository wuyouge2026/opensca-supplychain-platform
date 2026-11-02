"""综合报告渲染器：复用 ChecklistReportRenderer，仅替换模板与映射清单。

设计约束（plan.md 任务 5 / CON-1）：

- docxtpl 渲染、strict 校验、参数注入、告警收集全部继承自
  :class:`opensca_scanner.core.checklist.renderer.ChecklistReportRenderer`——
  渲染口径唯一实现原则（Java 不碰 docx，本模块不复制 docxtpl 逻辑）。
- 默认绑定 ``templates/docx/composite_template.docx`` +
  ``rules/composite_template.map.yaml``（CON-2 同步集成员）。
"""

from __future__ import annotations

from pathlib import Path

from opensca_scanner.core.checklist.renderer import ChecklistReportRenderer

#: ``opensca_scanner/`` 包根（与 checklist.manifest._package_root 同一定位方式）
_PACKAGE_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_TEMPLATE = "templates/docx/composite_template.docx"
DEFAULT_MANIFEST = "rules/composite_template.map.yaml"


def default_template_path() -> Path:
    """composite 模板默认路径。"""
    return _PACKAGE_ROOT / DEFAULT_TEMPLATE


def default_manifest_path() -> Path:
    """composite 映射清单默认路径。"""
    return _PACKAGE_ROOT / DEFAULT_MANIFEST


class CompositeDocxRenderer(ChecklistReportRenderer):
    """《软件供应链安全风险评估报告（综合）》docx 渲染器。

    用法与 :class:`ChecklistReportRenderer` 完全一致::

        renderer = CompositeDocxRenderer()
        warnings = renderer.validate(context, strict=False)
        renderer.render(context, "report.docx", params={...}, strict=True)

    Attributes:
        template_path: 解析后的模板路径（默认 composite_template.docx）。
        manifest: 加载后的映射清单（含 required_roots/enums/rules）。
        manifest_problems: 清单自检问题（构造时发现，validate 会并入）。
    """

    def __init__(
        self,
        template: str | Path | None = None,
        manifest: str | Path | None = None,
    ) -> None:
        super().__init__(
            template=template if template is not None else default_template_path(),
            manifest=manifest if manifest is not None else default_manifest_path(),
        )
