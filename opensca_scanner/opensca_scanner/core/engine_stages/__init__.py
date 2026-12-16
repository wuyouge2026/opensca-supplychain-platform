"""引擎阶段注册表（A-01 编排器拆分）。

新增引擎三步：
  1. 在 ``external_engines.py``（子进程型，可并行）或 ``inline_stages.py``
     （CPU 密集/串行）实现 ``EngineStage`` 子类；
  2. 在本模块 ``build_default_stages`` 里注册一行；
  3. 不需要改编排器（scan_engine.run）——注册顺序即合并顺序。
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from opensca_scanner.core.engine_stages.base import EngineStage, StageContext
from opensca_scanner.core.engine_stages.external_engines import (
    DastPrecheckStage,
    DastStage,
    DepreachStage,
    JellyStage,
    MisconfigStage,
    OsvscannerStage,
    ProvenanceStage,
    SecretStage,
    SemgrepStage,
    TrivyStage,
    ZizmorStage,
)
from opensca_scanner.core.engine_stages.inline_stages import (
    ActivityCheckStage,
    CNVulnStage,
    CodeCloneStage,
    ContainerCheckStage,
    FuzzingStage,
    IastStage,
    VersionPolicyStage,
)

logger = logging.getLogger(__name__)

#: 并行阶段的进度映射区间（与拆分前 run() 的 40%→80% 阶段对齐）
_PROGRESS_START = 40
_PROGRESS_SPAN = 40
#: 并行上限：外部引擎以 subprocess/IO 等待为主，8 路足够且不会把机器打满
_MAX_WORKERS = 8


def build_default_stages(ctx: StageContext) -> list:
    """构建默认编排的全部阶段。

    注册顺序 = 合并顺序（与拆分前 run() 的引擎块顺序逐一对齐，保证
    发现进入 all_findings 的次序、去重与评分口径不变）。

    顺序 = 拆分前 run() 的引擎块顺序逐一对齐：
    DAST 预检 → trivy → semgrep → depreach → osv → jelly → dast → IAST →
    fuzzing → 代码克隆 → secret → provenance → misconfig → zizmor → 管线规则探针
    （activityCheck / containerCheck / versionPolicy / cnVuln）。
    （并行阶段只重排 scan 时序，merge 次序由本表决定，保证发现次序不变。）
    """
    stages: list[EngineStage] = [
        DastPrecheckStage(ctx),
        TrivyStage(ctx),
        SemgrepStage(ctx),
        DepreachStage(ctx),
        OsvscannerStage(ctx),
        JellyStage(ctx),
        DastStage(ctx),
        IastStage(ctx),
        FuzzingStage(ctx),
        CodeCloneStage(ctx),
        SecretStage(ctx),
        ProvenanceStage(ctx),
        MisconfigStage(ctx),
        ZizmorStage(ctx),
        # 管线规则型引擎（规则在 pipeline.run 里执行，这里只做覆盖探针，P1-4）
        ActivityCheckStage(ctx),
        ContainerCheckStage(ctx),
        VersionPolicyStage(ctx),
        CNVulnStage(ctx),
    ]
    return stages


def _report(
    progress_callback: Callable[[int, str], None] | None, percent: int, message: str
) -> None:
    """上报阶段进度（回调异常不得影响扫描主流程）。"""
    if not progress_callback:
        return
    try:
        progress_callback(max(0, min(100, percent)), message)
    except Exception:  # noqa: BLE001 - 进度只是观测，不能让扫描失败
        logger.debug("阶段进度回调异常（已忽略）")


def _scan_one(stage: EngineStage) -> tuple[Any, str | None]:
    """执行单个阶段的 scan（失败返回 ``(None, error)``，不抛）。"""
    try:
        # 每次执行前清掉上一轮的跳过标记，避免状态串轮
        stage.skip_reason = None
        return stage.scan(), None
    except Exception as exc:  # noqa: BLE001 - 单引擎失败不阻断主扫描
        logger.warning("阶段 %s 扫描失败: %s", stage.name, exc)
        return None, f"扫描异常: {exc}"


def run_stages(
    stages: list[EngineStage],
    progress_callback: Callable[[int, str], None] | None = None,
    *,
    max_workers: int = _MAX_WORKERS,
) -> list[dict]:
    """执行阶段编排：**并行 scan、串行 merge**。

    这是 ``ScanEngine.run()`` 外部引擎段的唯一入口（原先是一段 400 行的内联块）。
    设计理由见 :mod:`base`：子进程/IO 阶段并行可重叠等待；合并阶段直接在共享
    StageContext 上追加，必须串行且按注册顺序，才能保证发现次序、去重与评分不变。

    Args:
        stages: ``build_default_stages`` 产出的阶段列表（顺序即合并顺序）
        progress_callback: 可选 ``(percent, message)`` 进度回调
        max_workers: 并行上限

    Returns:
        每阶段摘要：``[{stage, ran, findings, error}]``（可选 ``note``）——让"某个
        引擎到底跑没跑"可查，而不是只看到一个总数。``ran=False`` 时 ``error`` 带原因
        （未启用 / 启用但引擎不可用或前置条件不满足 / 扫描异常 / 合并异常）。
    """
    summary: list[dict] = []
    active: list[EngineStage] = []

    # 1) 启用判定（只读配置，不发子进程；异常视为禁用）
    for stage in stages:
        try:
            enabled = stage.should_run()
        except Exception as exc:  # noqa: BLE001
            logger.warning("阶段 %s 的启用判定失败，按禁用处理: %s", stage.name, exc)
            summary.append(
                {
                    "stage": stage.name,
                    "ran": False,
                    "findings": 0,
                    "error": f"should_run 异常: {exc}",
                }
            )
            continue
        if not enabled:
            summary.append(
                {"stage": stage.name, "ran": False, "findings": 0, "error": "未启用"}
            )
            continue
        active.append(stage)

    if not active:
        return summary

    results: dict[str, Any] = {}
    scan_errors: dict[str, str] = {}
    total = len(active)
    done = 0

    # 2) 串行阶段先跑（parallel=False：CPU 密集或依赖前序产物）
    for stage in [s for s in active if not s.parallel]:
        result, error = _scan_one(stage)
        results[stage.name] = result
        if error:
            scan_errors[stage.name] = error
        done += 1
        _report(
            progress_callback,
            _PROGRESS_START + int(_PROGRESS_SPAN * done / total),
            f"{stage.name} 完成",
        )

    # 3) 并行阶段（子进程/IO 等待互相重叠）
    parallel = [s for s in active if s.parallel]
    if parallel:
        workers = max(1, min(max_workers, len(parallel)))
        with ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="scan-stage"
        ) as pool:
            futures = {pool.submit(_scan_one, stage): stage for stage in parallel}
            for future in as_completed(futures):
                stage = futures[future]
                result, error = future.result()
                results[stage.name] = result
                if error:
                    scan_errors[stage.name] = error
                done += 1
                _report(
                    progress_callback,
                    _PROGRESS_START + int(_PROGRESS_SPAN * done / total),
                    f"{stage.name} 完成",
                )

    # 4) 合并：严格按注册顺序串行执行（共享 ctx，零竞争）
    for stage in active:
        # scan 抛异常，或阶段自身报告“启用但跳过”（引擎不可用/无 IaC 文件等）：
        # 都如实记为 ran=False + error，不进入 merge。
        failure = scan_errors.get(stage.name) or getattr(stage, "skip_reason", None)
        if failure:
            summary.append(
                {
                    "stage": stage.name,
                    "ran": False,
                    "findings": 0,
                    "error": str(failure),
                }
            )
            logger.info("阶段 %s 未运行：%s", stage.name, failure)
            continue
        before = len(stage.ctx.all_findings)
        try:
            stage.merge(results.get(stage.name), stage.ctx)
        except Exception as exc:  # noqa: BLE001 - 合并失败不阻断其它引擎
            logger.warning("阶段 %s 合并失败: %s", stage.name, exc)
            summary.append(
                {
                    "stage": stage.name,
                    "ran": False,
                    "findings": 0,
                    "error": f"合并异常: {exc}",
                }
            )
            continue
        added = len(stage.ctx.all_findings) - before
        # 管线规则型引擎的 finding 在 pipeline.run 阶段已进入 all_findings，
        # merge 不再新增；允许阶段自行回报归属发现数（默认仍用增量）。
        counter = getattr(stage, "coverage_findings", None)
        if callable(counter):
            try:
                counted = counter(results.get(stage.name), stage.ctx)
            except Exception:  # noqa: BLE001 - 计数失败退回增量，不影响扫描
                counted = None
            if isinstance(counted, int) and counted >= 0:
                added = counted
        entry = {"stage": stage.name, "ran": True, "findings": added, "error": ""}
        noter = getattr(stage, "coverage_note", None)
        if callable(noter):
            try:
                note = noter(results.get(stage.name), stage.ctx)
            except Exception:  # noqa: BLE001 - 说明失败不影响覆盖结论
                note = None
            if note:
                entry["note"] = str(note)
        summary.append(entry)
        logger.info("阶段 %s 合并完成：新增 %d 条发现", stage.name, added)

    skipped = [item["stage"] for item in summary if not item["ran"]]
    if skipped:
        logger.info("未启用/跳过的引擎阶段: %s", ", ".join(skipped))
    return summary
