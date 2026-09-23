"""检查表模块的服务间内部端点。

**为什么口径解析留在扫描服务**：`core/checklist/` 是检查表口径的唯一实现（术语去领域化、
模块映射、关键项、绑定表校验、以及真实 105 条检查表的回归），并且 **Java 侧没有 docx 库**
（`spring-api/pom.xml` 无 POI/docx4j，`ReportService` 只做 MinIO 列举与下载）。
Java 侧只负责：上传落 ObjectKey、落库、判权、审计、状态机、报告行登记 ——
与 `internal_graph` 同一个理由：两端各写一遍必然出现口径漂移。

端点当前只做「解析」（预览与落库前一步），落库由 Java 侧完成，因此这里**不碰数据库**。
"""

from __future__ import annotations

import hashlib
import json
import logging
import tempfile
from pathlib import Path
from typing import Any

from docx.opc.exceptions import PackageNotFoundError
from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile
from starlette.concurrency import run_in_threadpool

from opensca_scanner.core.checklist import (
    RULES,
    VERDICT_SCORE,
    ChecklistItem,
    ChecklistReportRenderer,
    ItemResponse,
    Verdict,
    apply_autofill,
    build_context,
    build_section_tree,
    facts_from_dict,
    facts_to_dict,
    import_checklist_docx,
    load_import_mapping,
    resolve_response,
    section_path,
)
from opensca_scanner.core.checklist import (
    summarize as engine_summarize,
)
from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/internal/checklist",
    tags=["internal-checklist"],
    # 内部接口统一要求服务间凭据（fail-closed），与 internal_graph/ai 一致
    dependencies=[Depends(require_internal_token)],
)

#: 条款类别 → `checklist_item.category` 的落库取值。
#: 检查表里是中文（管理/技术/数据），V12 的列默认值是英文枚举 `MANAGEMENT`，
#: 因此在这里显式映射，并把中文原值一并回传（`categoryRaw`），避免以后要改枚举时丢信息。
CATEGORY_CODES: dict[str, str] = {
    "管理": "MANAGEMENT",
    "技术": "TECHNICAL",
    "数据": "DATA",
}

#: 类别未命中映射时的落库取值（与列默认值一致，不猜新枚举）
DEFAULT_CATEGORY_CODE = "MANAGEMENT"
#: 单个检查表文件大小上限（docx；防止把内部端点当大文件通道用）
MAX_TEMPLATE_BYTES = 20 * 1024 * 1024


@router.post("/templates/parse")
async def parse_template(file: UploadFile = File(...)) -> dict[str, Any]:
    """解析检查表 docx，返回**可直接落库**的结构（不落库、不写文件系统外的任何状态）。

    Args:
        file: 检查表 docx（multipart）。只接受 docx：解析器基于 ``python-docx``，
            其它格式会以 400 返回而不是 500。

    Returns:
        ``{checksum, sourceFormat, itemCount, sections[], items[], substitutions[],
        warnings[], autoRulesStatus, autoBound{}, unboundRules[], bindingProblems[],
        moduleCounts{}}``

        - ``sections``：分组树（物化路径），落 ``checklist_section``；
        - ``items``：条款快照，落 ``checklist_item``（含 ``autoRuleCode``）；
        - ``bindingProblems`` 非空表示**绑定表校验未通过**，调用方应拒绝落库
          （宁可让人复核，也不要把绑定挂到错的条款上）。

    Raises:
        HTTPException: 400（空文件 / 超大 / 解析失败）、503/401（内部凭据，见 auth）
    """
    payload = await file.read()
    if not payload:
        raise HTTPException(status_code=400, detail="上传文件为空")
    if len(payload) > MAX_TEMPLATE_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"检查表文件过大：{len(payload)} 字节，上限 {MAX_TEMPLATE_BYTES} 字节",
        )

    suffix = Path(file.filename or "checklist.docx").suffix or ".docx"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as handle:
        handle.write(payload)
        temp_path = Path(handle.name)
    try:
        # 解析是同步阻塞的（python-docx + 正则替换），放线程池以免占住事件循环
        result = await run_in_threadpool(import_checklist_docx, temp_path)
    # 注意 python-docx 对损坏/非 docx 文件抛的是 PackageNotFoundError（不是 ValueError）：
    # 漏了它就会把调用方可修的问题变成 500，服务间接口不允许这样。
    except (ValueError, FileNotFoundError, PackageNotFoundError) as exc:
        # 解析失败属调用方可修的问题，返回 400 并带上原因，不让它变成 500
        raise HTTPException(status_code=400, detail=f"检查表解析失败：{exc}") from exc
    finally:
        temp_path.unlink(missing_ok=True)

    mapping = load_import_mapping()
    sections = build_section_tree(result.items)
    response = {
        "checksum": result.checksum,
        "sourceFormat": "docx",
        "itemCount": len(result.items),
        "sections": [
            {
                "path": section.path,
                "name": section.name,
                "level": section.level,
                "parentPath": section.parent_path,
                "sortOrder": section.sort_order,
                "itemCount": section.item_count,
            }
            for section in sections
        ],
        "items": [
            {
                "itemNo": item.item_id,
                "sectionPath": _section_path(item),
                "sortOrder": index,
                "category": CATEGORY_CODES.get(item.category, DEFAULT_CATEGORY_CODE),
                "categoryRaw": item.category,
                "content": item.content,
                "contentRaw": item.content_raw,
                "isKey": item.key_item,
                "autoRuleCode": item.auto_rule,
            }
            for index, item in enumerate(result.items, start=1)
        ],
        "substitutions": _substitutions(mapping, result.terminology_hits),
        "warnings": list(result.notes),
        "autoRulesStatus": result.auto_rules_status,
        "autoBound": result.auto_bound,
        "unboundRules": result.unbound_rules,
        "bindingProblems": result.binding_problems,
        "moduleCounts": result.modules,
    }
    logger.info(
        "检查表解析完成：%d 条，分组 %d 个，绑定 %d 条，checksum=%s",
        response["itemCount"], len(sections), len(result.auto_bound), result.checksum,
    )
    return response


@router.post("/autofill")
def autofill(payload: dict[str, Any]) -> dict[str, Any]:
    """按事实快照对给定条款执行自动回填（规则判据的唯一实现）。

    **为什么按负载传事实与条款、而不按作业 id**：事实在 Java 侧的 MySQL、条款在 V12 表里，
    扫描服务不连平台库；传负载可避免两端各写一遍取数逻辑（与 `internal_graph` 同一考量）。

    Args:
        payload: ``{projectId?, facts: {...}, items: [{itemNo, autoRuleCode}]}``。
            ``projectId`` 用于把证据里的 ``{projectId}`` 占位换成真实项目。

    Returns:
        ``{filled, skipped[{itemNo, reason}], responses[{itemNo, ruleCode, verdict,
        verdictLabel, machineReason, machineEvidence[]}], autoRulesStatus}``
        —— ``verdict`` 用**枚举名**（与 DB 列同值）；``verdictLabel`` 是给人看的中文。

    Raises:
        HTTPException: 400（facts 不可解析 / items 为空）、503・401（内部凭据）
    """
    facts_payload = payload.get("facts")
    if not isinstance(facts_payload, dict):
        raise HTTPException(status_code=400, detail="缺少 facts（事实快照对象）")
    try:
        facts = facts_from_dict(facts_payload)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"facts 无法解析：{exc}") from exc

    raw_items = payload.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise HTTPException(status_code=400, detail="items 不能为空")

    items: list[ChecklistItem] = []
    manual_verdicts: dict[str, Verdict] = {}
    skipped: list[dict[str, str]] = []
    for row in raw_items:
        if not isinstance(row, dict):
            skipped.append({"itemNo": "", "reason": "条目不是对象"})
            continue
        item_no = str(row.get("itemNo") or "").strip()
        rule_code = str(row.get("autoRuleCode") or "").strip()
        if not item_no:
            skipped.append({"itemNo": "", "reason": "缺 itemNo"})
            continue
        if rule_code not in RULES:
            skipped.append({"itemNo": item_no,
                            "reason": f"规则码不存在或未绑定：{rule_code or '（空）'}"})
            continue
        try:
            manual = _parse_verdict(row.get("manualVerdict"))
        except ValueError as exc:
            skipped.append({"itemNo": item_no, "reason": str(exc)})
            continue
        if manual is not None:
            manual_verdicts[item_no] = manual
        items.append(ChecklistItem(item_id=item_no, section="", l1="", content="",
                                   module="", auto_rule=rule_code))

    # 人工判定先落进应答对象，再由规则写机器字段：**冲突消解与得分都在这儿算**，
    # 不回 Java 再实现一遍（口径只有一份，见设计 §D.9）
    responses: dict[str, Any] = {
        item_no: ItemResponse(item_id=item_no, manual_verdict=verdict)
        for item_no, verdict in manual_verdicts.items()
    }
    apply_autofill(items, facts, responses)
    project_id = payload.get("projectId")

    # 对**每个**条款都返回一行：规则没命中时 machineVerdict=null，但生效值/得分仍由这里算。
    # 为什么必须这样：调用方要能据此**清空**上一次写入的机器判定——否则评估人撑销一项确认后，
    # 库里会残留一份“依据已不存在”的机器结论，而报告是读库生成的（完整性风险，见设计 §D.14）。
    rows: list[dict[str, Any]] = []
    for item in items:
        response = responses.get(item.item_id)
        resolved = (resolve_response(response) if response is not None
                    else ItemResponse(item_id=item.item_id))
        prefilled = resolved.machine_verdict is not None
        if not prefilled:
            # 规则返回“无数据不预填”是**正确行为**，单独标出而不算失败
            skipped.append({"itemNo": item.item_id, "reason": "规则判定为「无数据，不预填」"})
        rows.append({
            "itemNo": item.item_id,
            "ruleCode": item.auto_rule,
            "prefilled": prefilled,
            "verdict": resolved.machine_verdict.name if prefilled else None,
            "verdictLabel": resolved.machine_verdict.value if prefilled else None,
            "machineReason": resolved.machine_evidence if prefilled else None,
            "machineEvidence": (_resolve_project_placeholder(resolved.machine_evidence_json, project_id)
                                if prefilled else []),
            "manualVerdict": resolved.manual_verdict.name if resolved.manual_verdict else None,
            "effectiveVerdict": resolved.effective_verdict.name,
            "effectiveVerdictLabel": resolved.effective_verdict.value,
            "conflict": resolved.conflict is not None,
            "conflictType": resolved.conflict.name if resolved.conflict else None,
            "score": VERDICT_SCORE.get(resolved.effective_verdict),
        })

    prefilled_rows = [row for row in rows if row["prefilled"]]
    logger.info("自动回填执行完成：预填 %d 条 / 未命中 %d 条（全部返回，便于调用方清理旧值）",
                len(prefilled_rows), len(skipped))
    return {
        "filled": len(prefilled_rows),
        "skipped": skipped,
        "responses": rows,
        "autoRulesStatus": str(load_import_mapping().get("auto_rules_status") or ""),
    }


@router.post("/resolve")
def resolve(payload: dict[str, Any]) -> dict[str, Any]:
    """纯口径端点：由人工判定（＋已有机器判定）算生效判定、冲突与得分。

    **为什么单开一个端点**：105 条里绝大多数条款没有绑定规则（制度类永不绑定），
    填写时同样要当场算出生效值；复用 ``/autofill`` 会因为“未绑定规则”把它们跳过。
    这里不碰事实、不跑规则，只做冲突消解与计分——口径与 ``/autofill`` 同一份实现
    （``resolve_response`` + ``VERDICT_SCORE``），不存在两套。

    Args:
        payload: ``{items: [{itemNo, manualVerdict?, machineVerdict?}]}``；
            两个判定都接受枚举名或中文标签，空值 = 未评估

    Returns:
        ``{responses: [{itemNo, manualVerdict, machineVerdict, effectiveVerdict,
        effectiveVerdictLabel, conflict, conflictType, score}], skipped[]}``

    Raises:
        HTTPException: 400（items 为空）、503・401（内部凭据）
    """
    raw_items = payload.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise HTTPException(status_code=400, detail="items 不能为空")

    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for row in raw_items:
        if not isinstance(row, dict):
            skipped.append({"itemNo": "", "reason": "条目不是对象"})
            continue
        item_no = str(row.get("itemNo") or "").strip()
        if not item_no:
            skipped.append({"itemNo": "", "reason": "缺 itemNo"})
            continue
        try:
            manual = _parse_verdict(row.get("manualVerdict"))
            machine = _parse_verdict(row.get("machineVerdict"))
        except ValueError as exc:
            skipped.append({"itemNo": item_no, "reason": str(exc)})
            continue

        resolved = resolve_response(ItemResponse(
            item_id=item_no, manual_verdict=manual, machine_verdict=machine))
        rows.append({
            "itemNo": item_no,
            "manualVerdict": resolved.manual_verdict.name if resolved.manual_verdict else None,
            "machineVerdict": resolved.machine_verdict.name if resolved.machine_verdict else None,
            "effectiveVerdict": resolved.effective_verdict.name,
            "effectiveVerdictLabel": resolved.effective_verdict.value,
            "conflict": resolved.conflict is not None,
            "conflictType": resolved.conflict.name if resolved.conflict else None,
            "score": VERDICT_SCORE.get(resolved.effective_verdict),
        })

    return {"responses": rows, "skipped": skipped}


#: 引擎版本（写入 checklist_assessment_summary.engine_version，供“同输入同输出”复核）
ENGINE_VERSION = "checklist-engine-1.0"


@router.post("/summarize")
def summarize_assessment(payload: dict[str, Any]) -> dict[str, Any]:
    """合成评分摘要（模块得分 / 覆盖率 / 否决门 / 结论 / 材料缺口）。

    **为什么在扫描服务算**：``core/checklist/scoring.py`` 是口径的唯一实现，
    且已与已发布报告的得分逐项对齐；在 Java 重写一遍必然漂移（设计 §D.9）。

    Args:
        payload: ``{facts: {...}, items: [{itemNo, section?, l1?, l2?, module?,
            autoRuleCode?, manualVerdict?, machineVerdict?, isKey?,
            machineReason?, machineEvidence?}]}``；
            ``module`` 缺省时由条款号前缀推导（``C2-1`` → ``C2``）

    Returns:
        ``{engineVersion, payloadHash, overall, modules[], groups{}, counts{},
        coverage, conflictCount, exemptionCount, gates[], vetoPassed, grade,
        gradeReason, conclusion, missingMaterials[]}``

    Raises:
        HTTPException: 400（items 为空 / facts 不可解析）、503・401（内部凭据）
    """
    items, responses = _engine_inputs(payload)
    facts = _facts_from_payload(payload)
    summary = engine_summarize(items, responses, facts)
    body = _summary_json(summary)
    body["engineVersion"] = ENGINE_VERSION
    body["payloadHash"] = _payload_hash(items, responses, facts)
    logger.info("合成完成：合计 %s/%s（覆盖率 %.1f%%），结论 %s",
                summary.overall.earned, summary.overall.full,
                summary.coverage * 100, summary.conclusion)
    return body


#: docx 的 MIME 类型（响应里得给对，否则 Java 侧当文本处理）
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


@router.post("/render")
def render_report(payload: dict[str, Any]) -> Response:
    """渲染检查表报告 docx（口径与渲染都在这里；Java 只负责存取与登记）。

    Args:
        payload: ``{items: [...], facts: {...}, blocks?: {...}, params?: {...}, strict?: bool}``
            - ``blocks``：引擎无法推导的章节（标准清单/产品清单/测评方法/风险与处置/证据清单等）；
            - ``params``：报告参数（编号/密级/日期/签署栏）；
            - ``strict``：默认 true——校验不过就 400 并列出缺哪些根键，**不产出半成品报告**

    Returns:
        docx 字节流；响应头 ``X-Report-Validation-Warnings`` 给出校验告警条数

    Raises:
        HTTPException: 400（校验未通过 / 模板缺失 / docxtpl 不可用）、503・401（内部凭据）
    """
    items, responses = _engine_inputs(payload)
    facts = _facts_from_payload(payload)
    summary = engine_summarize(items, responses, facts)
    blocks = payload.get("blocks") if isinstance(payload.get("blocks"), dict) else None
    params = payload.get("params") if isinstance(payload.get("params"), dict) else None
    strict = bool(payload.get("strict", True))

    context = build_context(report={}, items=items, responses=responses, summary=summary,
                            facts=facts, blocks=blocks)
    renderer = ChecklistReportRenderer()
    warnings = renderer.validate(context, strict=False)

    try:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "report.docx"
            renderer.render(context, target, params=params, strict=strict)
            content = target.read_bytes()
    except ValueError as exc:
        # 校验不过（如缺章节数据）→ 400 并带上原因，让调用方补齐；**不产半成品**
        raise HTTPException(status_code=400, detail=f"报告渲染未通过：{exc}") from exc

    logger.info("报告渲染完成：%d 条款，%d 字节，告警 %d 条",
                len(items), len(content), len(warnings))
    return Response(
        content=content,
        media_type=DOCX_MIME,
        headers={"X-Report-Validation-Warnings": str(len(warnings))},
    )


def _facts_from_payload(payload: dict[str, Any]) -> Any:
    """从负载取事实快照（缺 / 坏一律 400，不让最后算出个假分数）。"""
    raw = payload.get("facts")
    if not isinstance(raw, dict):
        raise HTTPException(status_code=400, detail="缺少 facts（事实快照对象）")
    try:
        return facts_from_dict(raw)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"facts 无法解析：{exc}") from exc


def _engine_inputs(payload: dict[str, Any]) -> tuple[list[ChecklistItem], dict[str, ItemResponse]]:
    """装配引擎输入（条款 + **已消解**的应答）。summarize 与 render 共用，避免两处各拼一遍。"""
    raw_items = payload.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise HTTPException(status_code=400, detail="items 不能为空")

    items: list[ChecklistItem] = []
    responses: dict[str, ItemResponse] = {}
    for row in raw_items:
        if not isinstance(row, dict):
            continue
        item_no = str(row.get("itemNo") or "").strip()
        if not item_no:
            continue
        try:
            manual = _parse_verdict(row.get("manualVerdict"))
            machine = _parse_verdict(row.get("machineVerdict"))
        except ValueError as exc:
            raise HTTPException(status_code=400,
                                detail=f"条款 {item_no} 的判定无法解析：{exc}") from exc
        items.append(ChecklistItem(
            item_id=item_no,
            section=str(row.get("section") or ""),
            l1=str(row.get("l1") or ""),
            l2=str(row.get("l2") or ""),
            content=str(row.get("content") or ""),
            # 模块只在一处推导：V12 的 checklist_item 没有 module 列，而报告按模块分组
            module=str(row.get("module") or item_no.split("-", 1)[0]),
            auto_rule=str(row.get("autoRuleCode") or ""),
            key_item=bool(row.get("isKey")),
        ))
        responses[item_no] = resolve_response(ItemResponse(
            item_id=item_no,
            manual_verdict=manual,
            machine_verdict=machine,
            machine_rule=str(row.get("autoRuleCode") or ""),
            machine_evidence=str(row.get("machineReason") or ""),
            machine_evidence_json=list(row.get("machineEvidence") or []),
        ))
    if not items:
        raise HTTPException(status_code=400, detail="items 里没有有效条款")
    return items, responses


def _payload_hash(items: list[ChecklistItem], responses: dict[str, ItemResponse],
                  facts: Any) -> str:
    """输入指纹：同输入必须同输出（写入快照，供事后复核）。"""
    canonical = json.dumps({
        "items": [{"itemNo": item.item_id, "module": item.module} for item in items],
        "verdicts": {no: response.effective_verdict.name
                     for no, response in sorted(responses.items())},
        "facts": facts_to_dict(facts),
    }, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _summary_json(summary: Any) -> dict[str, Any]:
    """把 ScoreSummary 转成给 Java 落库 / 展示的结构。"""
    return {
        "overall": _module_json(summary.overall),
        "modules": [_module_json(module) for module in summary.modules],
        "groups": {name: _module_json(score) for name, score in summary.groups.items()},
        "counts": summary.counts,
        "coverage": summary.coverage,
        "conflictCount": len(summary.conflicts),
        "exemptionCount": len(summary.exemptions),
        "gates": [{"no": gate.no, "item": gate.item, "result": gate.result,
                   "detail": gate.detail} for gate in summary.gates],
        "vetoPassed": summary.veto_passed,
        "grade": summary.grade.value,
        "gradeReason": summary.grade_reason,
        "conclusion": summary.conclusion,
        "missingMaterials": summary.missing_materials,
    }


def _module_json(score: Any) -> dict[str, Any]:
    """单模块得分（``rate`` 为 None 表示全未评估）。"""
    return {"name": score.name, "earned": score.earned, "full": score.full,
            "judged": score.judged, "total": score.total, "rate": score.rate,
            "rateText": score.rate_text}


def _parse_verdict(text: Any) -> Verdict | None:
    """解析人工判定（枚举名或中文标签）；空值返回 ``None``。

    Args:
        text: 取值，如 ``"CONFORM"`` / ``"符合"`` / ``""``

    Returns:
        判定枚举；空值返回 ``None``（＝未填）

    Raises:
        ValueError: 取值无法识别（由调用方记入 ``skipped``，不让整批失败）
    """
    if text is None or str(text).strip() == "":
        return None
    cleaned = str(text).strip()
    for verdict in Verdict:
        if cleaned in (verdict.name, verdict.value):
            return verdict
    allowed = "、".join(f"{v.name}/{v.value}" for v in Verdict)
    raise ValueError(f"人工判定取值 `{cleaned}` 无法识别，允许：{allowed}")


def _resolve_project_placeholder(evidence: list[dict[str, Any]],
                                 project_id: Any) -> list[dict[str, Any]]:
    """把证据里的 ``{projectId}`` 占位换成真实项目；拿不到项目就原样保留（不猜）。"""
    if project_id is None or project_id == "":
        return evidence
    project = str(project_id)
    return [
        {key: value.replace("{projectId}", project) if isinstance(value, str) else value
         for key, value in row.items()}
        for row in evidence
    ]


def _section_path(item: Any) -> str:
    """条款所属的分组路径。

    直接复用包里的 :func:`section_path`，不在这儿再拼一次：分两处写就会漂
    （含斜杠的分类名「总体方针/策略」就是这么被抓出来的）。
    """
    return section_path(item.section, item.l1, item.l2)


def _substitutions(mapping: dict[str, Any], hits: dict[str, int]) -> list[dict[str, Any]]:
    """把"术语命中次数"还原成 ``{pattern, replacement, count}``（设计 §4.2 响应格式）。

    按映射表里声明的顺序输出，便于前端逐条高亮；命中数为 0 的不返回，避免噪音。
    """
    rows: list[dict[str, Any]] = []
    for pair in mapping.get("terminology") or []:
        if not isinstance(pair, (list, tuple)) or len(pair) < 2:
            continue
        pattern, replacement = str(pair[0]), str(pair[1])
        count = int(hits.get(pattern, 0))
        if count:
            rows.append({"pattern": pattern, "replacement": replacement, "count": count})
    return rows
