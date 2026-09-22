"""检查表评估命令行入口：取数 → 导出填写表 → 导回 → 合成报告。

四个子命令串成完整闭环（**免前端**，人工在 Excel 里填）::

    # 1) 从平台取技术事实（也可用 --facts 喂离线快照）
    python -m opensca_scanner.core.checklist.cli facts \
        --project-id 50 --scan-task-id 38 --out facts.json

    # 2) 导出填写表（自动带上「技术检测结论」，人工只填最后三列）
    python -m opensca_scanner.core.checklist.cli export-form \
        --checklist 供应链安全检查表.docx --facts facts.json --out fill-form.csv

    # 3) 人工填好后导回（错填会逐行报错并拒绝继续，不会静默丢判定）
    python -m opensca_scanner.core.checklist.cli import-form \
        --checklist 供应链安全检查表.docx --form fill-form.csv --actor 张三 --out responses.json

    # 4) 合成报告
    python -m opensca_scanner.core.checklist.cli report \
        --checklist 供应链安全检查表.docx --form fill-form.csv --facts facts.json \
        --params report-params.json --out 软件供应链安全风险评估报告.docx

退出码：``0`` 成功；``2`` 输入不合规（填写表有错、缺参数）；``1`` 其他失败。
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from .autofill import apply_autofill, is_autofillable, rule_catalog
from .facts_source import (
    MANUAL_FACT_KEYS,
    facts_from_dict,
    facts_from_platform,
    facts_to_dict,
    load_facts,
    save_facts,
)
from .fill_form import (
    FillImportResult,
    export_fill_form,
    export_instructions,
    import_fill_form,
    merge_fills,
)
from .importer import import_checklist_docx, load_import_mapping
from .models import ChecklistItem, Facts, ItemResponse, resolve_response
from .renderer import DEFAULT_PARAMS, ChecklistReportRenderer, build_context
from .scoring import MODULE_NAME, MODULE_ORDER, summarize

logger = logging.getLogger(__name__)

#: 默认平台地址（本机 docker compose 起的平台）
DEFAULT_BASE_URL = "http://127.0.0.1:8080"

#: 凭据来源环境变量（与平台 .env 同名，便于直接复用）
ENV_KEYS = {
    "username": "OPENSCA_ADMIN_USERNAME",
    "password": "OPENSCA_ADMIN_PASSWORD",
    "token": "OPENSCA_TOKEN",
}


class CliError(RuntimeError):
    """命令行层面的可预期错误（缺参数、输入文件不合规）。"""


# ── 入口 ────────────────────────────────────────────────────────────────


def build_parser() -> argparse.ArgumentParser:
    """构造带四个子命令的参数解析器。"""
    parser = argparse.ArgumentParser(
        prog="checklist",
        description="供应链安全检查表评估闭环（导入检查表 → 自动回填 → 人工填写 → 合成报告）",
    )
    parser.add_argument("--verbose", action="store_true", help="打印引擎 INFO 日志")
    sub = parser.add_subparsers(dest="command", required=True)

    facts = sub.add_parser("facts", help="从平台按项目取技术事实快照")
    _add_facts_args(facts, need_facts_file=False)
    facts.add_argument("--out", required=True, help="事实快照输出路径（JSON）")
    facts.set_defaults(handler=cmd_facts)

    rules = sub.add_parser("rules", help="打印自动回填规则与条款绑定表（供业务复核）")
    rules.add_argument("--mapping", help="导入映射路径（默认取包内 checklist_import_map.yaml）")
    rules.set_defaults(handler=cmd_rules)

    export = sub.add_parser("export-form", help="导出填写表（含技术检测结论）")
    export.add_argument("--checklist", required=True, help="检查表 docx 路径")
    export.add_argument("--out", required=True, help="填写表 CSV 输出路径")
    _add_facts_args(export, need_facts_file=True, project_id=False, scan_task_id=False)
    export.set_defaults(handler=cmd_export_form)

    back = sub.add_parser("import-form", help="导回填写表并校验")
    back.add_argument("--checklist", required=True, help="检查表 docx 路径")
    back.add_argument("--form", required=True, help="已填写的 CSV 路径")
    back.add_argument("--actor", default="", help="填写人（写入每条应答）")
    back.add_argument("--out", help="应答 JSON 输出路径（可选，供交接与留痕）")
    _add_facts_args(back, need_facts_file=True, project_id=False, scan_task_id=False)
    back.set_defaults(handler=cmd_import_form)

    report = sub.add_parser("report", help="合并人工填写与技术检测，合成报告")
    report.add_argument("--checklist", required=True, help="检查表 docx 路径")
    report.add_argument("--form", required=True, help="已填写的 CSV 路径")
    report.add_argument("--out", required=True, help="报告 docx 输出路径")
    report.add_argument("--actor", default="", help="填写人")
    report.add_argument("--params", help="报告参数 JSON（编号/密级/日期/签署栏）")
    report.add_argument("--blocks", help="不可推导章节的数据 JSON（封面章节/漏洞清单等）")
    report.add_argument("--template", help="报告模板 docx（默认取包内模板）")
    report.add_argument("--no-strict", action="store_true", help="渲染前校验失败也出报告（不推荐）")
    _add_facts_args(report, need_facts_file=True, project_id=True, scan_task_id=True)
    report.set_defaults(handler=cmd_report)
    return parser


def _add_facts_args(
    parser: argparse.ArgumentParser,
    *,
    need_facts_file: bool,
    project_id: bool = True,
    scan_task_id: bool = True,
) -> None:
    """给子命令挂上"技术事实从哪来"的一组参数。"""
    parser.add_argument("--facts", help="离线事实快照 JSON（与 --project-id 二选一）")
    if project_id:
        parser.add_argument("--project-id", type=int, help="从平台取数的项目 ID")
    if scan_task_id:
        parser.add_argument("--scan-task-id", type=int, help="本次评估绑定的扫描任务 ID（留痕）")
    parser.add_argument("--manual-facts", help="人工确认事实 JSON（补平台取不到的字段）")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"平台地址（默认 {DEFAULT_BASE_URL}）")
    parser.add_argument("--token", help="Bearer token（优先于用户名口令）")
    parser.add_argument("--username", help="登录用户名")
    parser.add_argument("--password", help="登录口令")
    parser.add_argument("--env-file", help="从 .env 读取 OPENSCA_ADMIN_* 凭据")
    if need_facts_file:
        return


def main(argv: list[str] | None = None) -> int:
    """CLI 主入口。"""
    _force_utf8_stdout()
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        return int(args.handler(args))
    except CliError as exc:
        print(f"\n输入有问题，已停止：{exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError) as exc:
        print(f"\n已停止：{exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 — CLI 边界：给一行可读错误，不向用户抛栈
        print(f"\n失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


# ── 子命令 ──────────────────────────────────────────────────────────────


def cmd_facts(args: argparse.Namespace) -> int:
    """取技术事实并落盘。"""
    facts = _facts_from_args(args, required=True)
    assert facts is not None  # required=True 时必然有值
    save_facts(facts, args.out)
    _print_facts(facts)
    print(f"\n已写入 {args.out}")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    """打印规则目录与条款绑定表（业务复核用）。"""
    mapping = load_import_mapping(args.mapping)
    bindings = [row for row in (mapping.get("auto_rules") or []) if isinstance(row, dict)]
    catalog = {row["code"]: row for row in rule_catalog()}

    print(f"自动回填规则 {len(catalog)} 条，已绑定条款 {len(bindings)} 条")
    status = str(mapping.get("auto_rules_status") or "")
    if status:
        print(f"绑定表状态：{status} —— 绑定属业务判断，未经确认前不应视为既定规则")
    print()
    print(f"{'规则':<5} {'名称':<22} {'目标条款':<8} 判据/依据")
    print("-" * 100)
    for row in bindings:
        rule = catalog.get(str(row.get("rule")), {})
        print(f"{str(row.get('rule')):<5} {str(rule.get('title', '?')):<22} "
              f"{str(row.get('item')):<8} {row.get('why', '')}")

    bound = {str(row.get("rule")) for row in bindings}
    unbound = [code for code in catalog if code not in bound]
    if unbound:
        print("\n未绑定任何条款的规则（有判据但没有条款在问它，或语义不等价）：")
        for code in unbound:
            print(f"  {code} {catalog[code]['title']} —— {catalog[code]['item_hint']}")
    print("\n提示：制度/预案/培训/协议类条款永不绑定（机器不替被评估方判定有没有制度）。")
    return 0


def cmd_export_form(args: argparse.Namespace) -> int:
    """导出填写表与填写说明。"""
    items = _import_checklist(args.checklist)
    facts = _facts_from_args(args, required=False)
    responses: dict[str, ItemResponse] = {}
    filled = apply_autofill(items, facts, responses) if facts is not None else {}

    target = export_fill_form(items, args.out, responses=responses)
    instructions = export_instructions(Path(target).with_name("填写说明.md"))

    bound = [item for item in items if is_autofillable(item)]
    print(f"检查表条款 {len(items)} 条，其中可由机器判定的绑定条款 {len(bound)} 条")
    if facts is None:
        print("（未提供技术事实，填写表里的「技术检测结论」为空——建议先跑 facts 子命令）")
    else:
        print(f"已按技术检测预填 {len(filled)} 条，其余 {len(items) - len(filled)} 条需人工判定")
    print(f"\n填写表: {target}\n填写说明: {instructions}")
    if facts is None:
        print("\n注意：没有技术事实时，实测列全空，冲突检测与实测部分将无法成立。")
    return 0


def cmd_import_form(args: argparse.Namespace) -> int:
    """导回填写表并校验；顺带做一次预检（需要技术事实才有分数）。"""
    items = _import_checklist(args.checklist)
    result = import_fill_form(args.form, items, actor=args.actor)
    _print_fill_result(result)
    if not result.ok:
        print("\n填写表存在问题，未产出结果；请修正后重跑。", file=sys.stderr)
        return 2
    if args.out:
        _save_responses(result.responses, Path(args.out))
        print(f"已写入 {args.out}")
    facts = _facts_from_args(args, required=False)
    if facts is not None:
        print()
        _print_precheck(items, result.responses, facts)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """合成报告：自动回填 + 人工填写 + 冲突消解 + 评分 + 渲染。"""
    items = _import_checklist(args.checklist)
    facts = _facts_from_args(args, required=True)
    assert facts is not None

    responses: dict[str, ItemResponse] = {}
    filled = apply_autofill(items, facts, responses)
    print(f"技术检测已预填 {len(filled)} 条")

    fill = import_fill_form(args.form, items, actor=args.actor)
    _print_fill_result(fill)
    if not fill.ok:
        print("\n填写表存在问题，未生成报告；请修正后重跑。", file=sys.stderr)
        return 2

    merge_fills(responses, fill)
    for response in responses.values():
        resolve_response(response)
    summary = summarize(items, responses, facts)
    print()
    _print_summary(summary)

    params = _read_json(args.params) if args.params else dict(DEFAULT_PARAMS)
    if not args.params:
        print("（未提供 --params：封面编号/密级/日期用模板默认值，正式交付请补上）")
    blocks = _read_json(args.blocks) if args.blocks else None
    context = build_context(
        report={}, items=items, responses=responses, summary=summary, facts=facts, blocks=blocks,
    )
    renderer = ChecklistReportRenderer(template=args.template)
    try:
        renderer.render(context, args.out, params=params, strict=not args.no_strict)
    except ValueError as exc:
        if "缺少根键" in str(exc) and not args.blocks:
            raise CliError(
                f"{exc}\n提示：上面这些章节没有技术事实源（标准清单 / 产品清单 / 测评方法 / "
                "系统信息 / 风险与处置 / 证据清单等），必须用 --blocks <章节数据.json> 提供"
            ) from exc
        raise
    print(f"\n报告已生成: {args.out}")
    return 0


# ── 事实解析 ────────────────────────────────────────────────────────────


def _facts_from_args(args: argparse.Namespace, *, required: bool) -> Facts | None:
    """按参数解析技术事实：``--facts`` 快照 > ``--project-id`` 平台取数 > ``--manual-facts``。

    ``--manual-facts`` 无论走哪条路径都会覆盖上去——平台取不到的字段（是否有审计报告、
    配置基线、是否仅用内网源等）只能靠评估人确认，不该由程序猜。

    Raises:
        CliError: ``required=True`` 且一条来源都没给
    """
    manual = _read_json(args.manual_facts) if getattr(args, "manual_facts", None) else None
    if getattr(args, "facts", None):
        facts = load_facts(args.facts)
    elif getattr(args, "project_id", None):
        print(f"正在从 {args.base_url} 取技术事实（project={args.project_id}）…")
        return facts_from_platform(
            args.base_url,
            project_id=args.project_id,
            scan_task_id=getattr(args, "scan_task_id", None),
            overrides=manual,
            **_credentials(args),
        )
    elif manual:
        facts = facts_from_dict(manual)
    else:
        facts = None

    if facts is not None and manual:
        facts = facts_from_dict({**facts_to_dict(facts), **manual})
    if facts is None and required:
        raise CliError(
            "缺少技术事实：用 --facts <事实快照.json> 提供离线快照，"
            "或用 --project-id <项目ID> 从平台取数（先跑 facts 子命令可生成快照）"
        )
    return facts


def _credentials(args: argparse.Namespace) -> dict[str, str]:
    """解析凭据：命令行 > 环境变量 > ``--env-file``（不打印任何取值）。"""
    provided: dict[str, str] = {}
    for name in ("token", "username", "password"):
        value = getattr(args, name, None)
        if value:
            provided[name] = str(value)
    fallback = _env_file_credentials(getattr(args, "env_file", None))
    for name, env_key in ENV_KEYS.items():
        provided.setdefault(name, os.environ.get(env_key, "") or fallback.get(name, ""))
    return {name: value for name, value in provided.items() if value}


def _env_file_credentials(path: str | None) -> dict[str, str]:
    """从 ``.env`` 读取三个键（读不到就返回空，由调用方给出缺凭据的错误）。"""
    if not path:
        return {}
    source = Path(path)
    if not source.exists():
        raise CliError(f"--env-file 指向的文件不存在: {source}")
    wanted = {env_key: name for name, env_key in ENV_KEYS.items()}
    found: dict[str, str] = {}
    for line in source.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        name = wanted.get(key.strip())
        if name:
            found[name] = value.strip().strip('"').strip("'")
    return found


# ── 打印 ────────────────────────────────────────────────────────────────


def _import_checklist(path: str) -> list[ChecklistItem]:
    """导入检查表并对导入质量做硬校验（未归模块或绑定错位直接停）。"""
    result = import_checklist_docx(path)
    print(f"检查表已导入：{len(result.items)} 条，checksum={result.checksum}")
    print(f"  模块分布：" + "，".join(f"{k} {v}" for k, v in sorted(result.modules.items())))
    if result.auto_bound:
        print(f"  自动回填绑定：" + "，".join(f"{k}={v}" for k, v in result.auto_bound.items()))
    if result.auto_rules_status:
        print(f"  注意：自动回填绑定表为「{result.auto_rules_status}」，未确认前不应视为既定规则")
    for note in result.notes:
        print(f"  提示：{note}")
    if not result.ok:
        problems = list(result.binding_problems)
        if result.unmapped_rows:
            problems.append(f"{len(result.unmapped_rows)} 条未归到模块（源表序号 {result.unmapped_rows[:10]}）")
        raise CliError("检查表导入不合格，先修导入映射：" + "；".join(problems))
    print()
    return result.items


def _print_facts(facts: Facts) -> None:
    """打印事实快照摘要。"""
    severity = "，".join(f"{k} {v}" for k, v in sorted(facts.findings_by_severity.items()))
    print("技术事实快照")
    print("-" * 72)
    print(f"  风险发现      {facts.finding_total} 条（{severity}）")
    print(f"  可修复        {facts.fix_version_available} 条有修复版本")
    print(f"  代码类发现    静态分析 {facts.sast_findings} 条，敏感信息 {facts.secret_findings} 条")
    print(f"  组件          {facts.components_total} 个（其中 {facts.components_with_vulns} 个命中漏洞）")
    print(f"  许可证        放行 {facts.license_allow} / 审查 {facts.license_review} / 拒绝 {facts.license_deny}"
          f" / 未声明 {facts.license_undeclared}")
    print(f"  资产清单      {facts.asset_count} 条")
    print(f"  SBOM          {facts.sbom_count} 份")
    print(f"  依赖拓扑      {facts.topology_nodes} 节点 / {facts.topology_edges} 边")
    print(f"  扫描          {facts.scans_total} 次（完成 {facts.scans_completed} 次）")
    if facts.scan_task_id:
        print(f"  绑定任务      #{facts.scan_task_id}")
    print("\n平台取不到、需评估人确认的字段（用 --manual-facts 补，留空则相关条款不预填）：")
    for name in MANUAL_FACT_KEYS:
        value = getattr(facts, name)
        mark = "未确认" if value in (None, ()) else str(value)
        print(f"  {name:<26} {mark}")


def _print_fill_result(result: FillImportResult) -> None:
    """打印导回结果。"""
    print(f"填写表已导回（{result.encoding}）：{result.summary}")
    if result.counts:
        print("  人工判定分布：" + "，".join(f"{k} {v}" for k, v in sorted(result.counts.items())))
    for warning in result.warnings:
        print(f"  告警：{warning}")
    for error in result.errors:
        print(f"  错误：{error}", file=sys.stderr)


def _module_label(module: str) -> str:
    """模块显示名（模块表里已经带上了代码，不要重复拼）。"""
    name = MODULE_NAME.get(module, "")
    return name if name.startswith(module) else f"{module} {name}".strip()


def _print_summary(summary: Any) -> None:
    """打印合成结果（覆盖率、模块得分、否决门、结论）。"""
    print(f"覆盖率 {summary.coverage:.1%}（已判定 {summary.overall.judged}/{summary.overall.total} 项）")
    print(f"合计 {summary.overall.earned}/{summary.overall.full} = "
          f"{summary.overall.rate if summary.overall.rate is not None else '—'}%")
    for module in sorted(summary.modules, key=lambda m: MODULE_ORDER.index(m.name)
                         if m.name in MODULE_ORDER else 99):
        if module.total == 0:
            continue
        print(f"  {_module_label(module.name)}: {module.rate_text}")
    counts = "，".join(f"{k} {v}" for k, v in sorted(summary.counts.items()) if v)
    print(f"判定分布：{counts}")
    print(f"否决门：{summary.gate_summary}")
    for gate in summary.gates:
        if gate.result != "通过":
            print(f"  {gate.no}. {gate.item}: {gate.result}（{gate.detail}）")
    if summary.conflicts:
        print(f"人工/实测冲突 {len(summary.conflicts)} 项：{summary.conflicts}")
    if summary.exemptions:
        print(f"豁免 {len(summary.exemptions)} 项：{summary.exemptions}")
    print(f"待补材料 {len(summary.missing_materials)} 项")
    print(f"结论：{summary.conclusion}（{summary.grade_reason}）")


def _print_precheck(items: list[ChecklistItem], responses: dict[str, ItemResponse], facts: Facts) -> None:
    """导回后的预检：合并技术检测后立即算一遍，让填写人当场看到后果。"""
    merged: dict[str, ItemResponse] = {}
    apply_autofill(items, facts, merged)
    merge_fills(merged, FillImportResult(responses=responses))
    for response in merged.values():
        resolve_response(response)
    summary = summarize(items, merged, facts)
    print("预检（合并技术检测后的实际结果）")
    _print_summary(summary)


# ── 杂项 ────────────────────────────────────────────────────────────────


def _save_responses(responses: dict[str, ItemResponse], target: Path) -> None:
    """把人工填写结果写成 JSON（交接给服务侧 / 留痕）。

    字段名刻意与设计 §4.3 的 ``PUT /responses/{itemId}`` 请求体对齐：``verdict`` 用**枚举名**
    （与 DB 列同值），``situationNote``/``responder`` 同名；「证据简述」按设计 §3.2 落到
    ``checklist_evidence``（``evidenceType=TEXT``），**不**塞进 response 行（DB 里没这个列）。

    这样 B 阶段这个文件可以被接口直接吃下，不需要再转一道；如果这里改用中文键，
    B 阶段就一定得写一层映射，而映射是漂移开始的地方。
    """
    payload = {
        item_id: {
            "verdict": response.manual_verdict.name if response.manual_verdict else "NOT_ASSESSED",
            "situationNote": response.note,
            "responder": response.actor,
            "evidences": ([{"evidenceType": "TEXT", "note": response.evidence}]
                          if response.evidence else []),
        }
        for item_id, response in sorted(responses.items())
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def _read_json(path: str | Path | None) -> dict[str, Any]:
    """读 JSON 对象文件。"""
    if not path:
        return {}
    source = Path(path)
    if not source.exists():
        raise CliError(f"文件不存在: {source}")
    payload = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise CliError(f"文件内容必须是 JSON 对象: {source}")
    return payload


def _force_utf8_stdout() -> None:
    """Windows 控制台默认不是 UTF-8，中文会乱码。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # pragma: no cover - 重定向到不可重配的流时
            continue


if __name__ == "__main__":  # pragma: no cover - 命令行入口
    raise SystemExit(main())