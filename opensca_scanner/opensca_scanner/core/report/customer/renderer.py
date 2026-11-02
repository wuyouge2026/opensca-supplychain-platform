"""客户整体报告渲染器：复用 ChecklistReportRenderer，仅替换模板与映射清单。

与 CompositeDocxRenderer 同一薄封装模式（CON-1）：docxtpl 渲染、strict 校验、
参数注入全部继承；默认绑定 ``templates/docx/customer_template.docx`` +
``rules/customer_template.map.yaml``（CON-2 同步集成员）。
"""

from __future__ import annotations

from pathlib import Path

from opensca_scanner.core.checklist.renderer import ChecklistReportRenderer

_PACKAGE_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_TEMPLATE = "templates/docx/customer_template.docx"
DEFAULT_MANIFEST = "rules/customer_template.map.yaml"


def default_template_path() -> Path:
    return _PACKAGE_ROOT / DEFAULT_TEMPLATE


def default_manifest_path() -> Path:
    return _PACKAGE_ROOT / DEFAULT_MANIFEST


class CustomerReportDocxRenderer(ChecklistReportRenderer):
    """《客户供应链安全评估整体报告》docx 渲染器。

    用法与 :class:`ChecklistReportRenderer` 完全一致（validate/render/strict 语义继承）。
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
