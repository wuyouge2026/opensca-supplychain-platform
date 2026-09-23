"""检查表评估核心：自动回填、冲突消解、合成评分、按映射清单渲染。

模块边界（与设计文档 §2 一致）：

- **本包只做计算与渲染**，不碰数据库、不碰 HTTP、不碰界面；
- 技术事实由调用方以 :class:`~.models.Facts` 传入（Java 侧从 MySQL 聚合），
  本包不自己去查库——否则会被迫复制租户过滤逻辑；
- 渲染依赖映射清单（``rules/checklist_template.map.yaml``）而非模板位置序号，
  因此模板改版只需改清单并跑回归。

典型用法::

    from opensca_scanner.core.checklist import (
        ChecklistItem, Facts, ItemResponse, Verdict,
        apply_autofill, resolve_response, summarize, build_context,
        ChecklistReportRenderer,
    )

    responses: dict[str, ItemResponse] = {}
    apply_autofill(items, facts, responses)        # 机器预填
    responses["A2-1"].manual_verdict = Verdict.PARTIAL   # 人工填写
    for response in responses.values():
        resolve_response(response)                 # 冲突消解（取更严者）
    summary = summarize(items, responses, facts)
    context = build_context(report=..., items=items, responses=responses,
                            summary=summary, facts=facts, blocks={...})
    ChecklistReportRenderer().render(context, "report.docx", params=params)
"""

from .autofill import (
    RULES,
    AutoFillResult,
    AutoFillRule,
    apply_autofill,
    evaluate_item,
    is_autofillable,
    rule_catalog,
)
from .facts_source import (
    MANUAL_FACT_KEYS,
    PlatformError,
    facts_from_dict,
    facts_from_platform,
    facts_to_dict,
    load_facts,
    save_facts,
)
from .fill_form import (
    FILL_COLUMNS,
    VERDICT_HINT,
    FillImportResult,
    export_fill_form,
    export_instructions,
    import_fill_form,
    merge_fills,
)
from .importer import (
    ImportResult,
    apply_terminology,
    build_section_tree,
    default_import_map_path,
    encode_section_segment,
    import_checklist_docx,
    load_import_mapping,
    match_module,
    section_path,
)
from .manifest import (
    default_manifest_path,
    default_template_path,
    load_manifest,
    thresholds_from_manifest,
    validate_context,
    validate_manifest,
)
from .models import (
    VERDICT_SCORE,
    VERDICT_SEVERITY,
    ChecklistItem,
    ChecklistSection,
    ConflictType,
    Facts,
    GateResult,
    Grade,
    ItemResponse,
    ModuleScore,
    ScoreSummary,
    Verdict,
    resolve_response,
)
from .renderer import (
    MODULE_TABLE,
    VERDICT_LABEL,
    ChecklistReportRenderer,
    apply_params,
    build_context,
    module_score_of,
    verdict_label,
)
from .scoring import (
    DEFAULT_THRESHOLDS,
    MODULE_NAME,
    MODULE_ORDER,
    collect_missing_materials,
    conclusion_of,
    evaluate_gates,
    evaluate_maturity,
    grade_of,
    group_missing_materials,
    score_modules,
    summarize,
)

__all__ = [
    # 模型
    "ChecklistItem",
    "ChecklistSection",
    "ConflictType",
    "Facts",
    "GateResult",
    "Grade",
    "ItemResponse",
    "ModuleScore",
    "ScoreSummary",
    "Verdict",
    "VERDICT_SCORE",
    "VERDICT_SEVERITY",
    "resolve_response",
    # 导入器
    "ImportResult",
    "apply_terminology",
    "build_section_tree",
    "default_import_map_path",
    "encode_section_segment",
    "import_checklist_docx",
    "load_import_mapping",
    "match_module",
    "section_path",
    # 事实取数与填写闭环
    "MANUAL_FACT_KEYS",
    "PlatformError",
    "facts_from_dict",
    "facts_from_platform",
    "facts_to_dict",
    "load_facts",
    "save_facts",
    "FILL_COLUMNS",
    "VERDICT_HINT",
    "FillImportResult",
    "export_fill_form",
    "export_instructions",
    "import_fill_form",
    "merge_fills",
    # 自动回填
    "AutoFillResult",
    "AutoFillRule",
    "RULES",
    "apply_autofill",
    "evaluate_item",
    "is_autofillable",
    "rule_catalog",
    # 合成引擎
    "DEFAULT_THRESHOLDS",
    "MODULE_NAME",
    "MODULE_ORDER",
    "collect_missing_materials",
    "conclusion_of",
    "evaluate_gates",
    "evaluate_maturity",
    "grade_of",
    "group_missing_materials",
    "score_modules",
    "summarize",
    # 清单与渲染
    "ChecklistReportRenderer",
    "MODULE_TABLE",
    "VERDICT_LABEL",
    "apply_params",
    "build_context",
    "default_manifest_path",
    "default_template_path",
    "load_manifest",
    "module_score_of",
    "validate_context",
    "validate_manifest",
    "verdict_label",
]
