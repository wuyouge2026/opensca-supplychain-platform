"""Celery 分布式任务队列配置。

提供异步任务执行环境，替代进程内队列。
"""

import json
import logging
import os
import time
from datetime import timedelta
from pathlib import Path

from celery import Celery
from celery.schedules import crontab

logger = logging.getLogger(__name__)

# Broker 和 Backend 配置
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
DATABASE_URL = os.getenv("DATABASE_URL", "")

celery_app = Celery(
    "opensca_scanner",
    broker=REDIS_URL,
    backend=REDIS_URL if not DATABASE_URL else f"db+{DATABASE_URL}",
)

# ── 默认配置 ─────────────────────────────────

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="Asia/Shanghai",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=3600,       # 单任务最大 1 小时
    task_soft_time_limit=3000,  # 软限制 50 分钟
    worker_max_tasks_per_child=100,
    worker_concurrency=4,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    result_expires=timedelta(days=7),
    # 训练任务路由到独立队列（由 training-worker 消费），避免挤占扫描任务
    task_routes={"opensca_scanner.training.*": {"queue": "training"}},
    imports=("opensca_scanner.service.training_tasks",
             "opensca_scanner.service.rulehub_tasks"),
)

# ── 定时任务 ─────────────────────────────────

# 规则库/特征库更新链路选择（对接 RuleHub 后由其统一分发）：
# OPENSCA_RULEHUB_ENABLED=true → 各通道更新统一走 RuleHub（rulehub_update_task），
#   停用旧的 libpack-refresh 定时（其"刷新 staging + 人工应用"两段式被取代）；
# 未启用 → 维持既有 refresh_libpack 定时（兼容未部署 RuleHub 的环境）。
_rulehub_enabled = (os.getenv("OPENSCA_RULEHUB_ENABLED") or "").strip().lower() in (
    "1", "true", "yes", "on")

beat_schedule = {
    "intel-collect-every-6-hours": {
        "task": "opensca_scanner.service.celery_app.intel_collect_task",
        "schedule": crontab(minute="0", hour="*/6"),
        "args": (),
    },
    "registry-scan-every-24-hours": {
        "task": "opensca_scanner.service.celery_app.scan_registries_task",
        "schedule": crontab(minute="0", hour="3"),  # 每天凌晨 3 点
        "args": (),
    },
    # R-05：知识库刷新自动化 —— 高频源（KEV/EPSS，情报时效性强）每 6 小时；
    # 大体量源（EOL/SPDX/恶意包）每日凌晨 2:30。结果写入 /app/data/libpack-refresh
    # （libpack current 为只读挂载，应用步骤见任务日志输出的说明）。
    # 对接 RuleHub 后由 rulehub-update-every-2-hours 统一取代（见 _rulehub_enabled 分支）。
    "libpack-refresh-intel-every-6-hours": {
        "task": "opensca_scanner.service.celery_app.refresh_libpack_task",
        "schedule": crontab(minute="30", hour="*/6"),
        "args": (["kev", "epss"],),
    },
    "libpack-refresh-daily": {
        "task": "opensca_scanner.service.celery_app.refresh_libpack_task",
        "schedule": crontab(minute="30", hour="2"),
        # D-01：activity（活跃度快照）并入每日刷新——匿名 GitHub 配额 60/h，
        # 每日一次完全在配额内；有 GITHUB_TOKEN 时配额无压力
        # cnvuln（2026-12-16）：NVD CVE API 全量补库，匿名档 6s/页约 20-30 分钟/轮，
        # 每日一次足够（拉取失败保留旧库，不影响其他源）
        "args": (["eol", "spdx", "malicious", "activity", "cnvuln"],),
    },
    # R-17：检测质量自检 —— 每周一 05:00 用带标签数据集评估恶意检测信号，
    # 产物落 /app/data/quality/（未命中清单是情报补库的固定输入）
    "detection-quality-weekly": {
        "task": "opensca_scanner.service.celery_app.detection_quality_task",
        "schedule": crontab(minute="0", hour="5", day_of_week="1"),
        "args": (),
    },
}

if _rulehub_enabled:
    # 对接 RuleHub：各通道规则/特征更新统一从规则库中心拉取并原子应用；
    # 高频情报（KEV/EPSS）与大源（EOL/SPDX/恶意包）的节奏差异由 RuleHub 服务端
    # 各通道同步节奏管理，平台侧只需按固定间隔检查版本（命中 304/幂等时秒级完成）。
    beat_schedule.pop("libpack-refresh-intel-every-6-hours", None)
    beat_schedule.pop("libpack-refresh-daily", None)
    beat_schedule["rulehub-update-every-2-hours"] = {
        "task": "opensca_scanner.service.celery_app.rulehub_update_task",
        "schedule": crontab(minute="0", hour="*/2"),
        "args": (),
    }

celery_app.conf.beat_schedule = beat_schedule


# ── 任务定义 ─────────────────────────────────


@celery_app.task(bind=True, max_retries=3, default_retry_delay=300)
def scan_task(self, scan_id: str, project_path: str, formats: list[str] | None = None):
    """执行扫描任务。

    Args:
        scan_id: 扫描任务 ID
        project_path: 项目路径
        formats: 输出格式列表
    """
    from opensca_scanner.cli.scan_engine import ScanEngine
    from opensca_scanner.service.db import create_storage

    storage = create_storage()
    formats = formats or ["json", "html"]

    try:
        storage.update(scan_id, {"status": "running", "started_at": _now()})

        output_dir = os.path.join(os.getenv("OUTPUT_DIR", "./output"), scan_id)
        engine = ScanEngine()
        report = engine.run(project_path, formats, output_dir)

        # 持久化结果
        from opensca_scanner.core.report.json_renderer import JSONRenderer
        renderer = JSONRenderer()
        result_data = renderer.render_to_dict(report)

        storage.set_result(scan_id, result_data)
        storage.update(scan_id, {
            "status": "completed",
            "completed_at": _now(),
            "overall_score": getattr(report, "overall_score", 0),
            "overall_level": getattr(report, "overall_level", ""),
        })

        # 更新资产和风险发现
        findings = result_data.get("all_findings", [])
        if findings:
            storage.set_findings(scan_id, findings)

        return {"status": "completed", "scan_id": scan_id}

    except Exception as exc:
        storage.update(scan_id, {
            "status": "failed",
            "error": str(exc),
            "completed_at": _now(),
        })
        raise self.retry(exc=exc)


@celery_app.task(bind=True, max_retries=3, default_retry_delay=300)
def scanner_object_task(self, request_data: dict):
    """执行对象存储输入/输出的扫描任务。"""
    try:
        from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
        from opensca_scanner.service.scanner_tasks import execute_scanner_task

        req = ScannerTaskCreateRequest(**request_data)
        return execute_scanner_task(req)
    except Exception as exc:
        raise self.retry(exc=exc)


@celery_app.task
def intel_collect_task():
    """定时情报采集任务。"""
    # Phase 3j：情报采集调度/入口已由 opensca-go 接管时，旧 beat 触发的任务直接跳过。
    import os as _os

    if (_os.getenv("OPENSCA_GO_OWNS_INTEL_COLLECT") or "").strip().lower() in {
        "1", "true", "yes", "on"
    }:
        return {"skipped": True, "reason": "intel collect owned by opensca-go"}
    from opensca_scanner.core.intel.intel_collector import run_intel_cycle
    from opensca_scanner.service.db import create_storage

    storage = create_storage()
    scan_results = storage.list_scan_results()

    scanned_components = []
    for scan in scan_results:
        for f in scan.get("findings", []):
            if isinstance(f, dict) and f.get("component"):
                scanned_components.append({
                    "name": f["component"],
                    "version": f.get("component_version", ""),
                    "project_id": scan.get("project_id", ""),
                    "project_name": scan.get("project_name", ""),
                    "scan_id": scan.get("scan_id", ""),
                })

    return run_intel_cycle(scanned_components)


@celery_app.task
def refresh_libpack_task(sources: list[str] | None = None):
    """定时刷新 libpack 知识库（R-05）。

    为什么产物落 /app/data/libpack-refresh 而不是直接写 libpack：current/ 为只读
    挂载（供应链防篡改设计）。任务产出 staging 目录 + 汇总日志；应用一步由部署侧
    执行（只读卷需经辅助容器，见 scripts/ops/refresh_libpack.py 的 --target 说明），
    staging 始终保持最新，应用动作是纯拷贝。
    """
    from opensca_scanner.core.intel.libpack_refresh import run
    from opensca_scanner.core.runtime_mode import libpack_root

    # 容器内固定 /app/data/libpack-refresh；宿主机跑测试/开发用 OPENSCA_REFRESH_OUT_DIR 覆盖
    out_dir = os.environ.get("OPENSCA_REFRESH_OUT_DIR", "/app/data/libpack-refresh")
    root = str(libpack_root() or "")
    sources = set(sources) or {"kev", "epss"}
    results = run(
        Path(out_dir),
        sources,
        Path(root) if root else None,
        None,
        50000,
        30000,
        cnvuln_build_db="cnvuln" in sources,
    ) or {}
    failed = [k for k, v in results.items() if str(v).startswith("FAIL")]
    return {
        "status": "completed" if not failed else "partial",
        "out_dir": out_dir,
        "results": results,
        "failed_sources": failed,
        "note": "staging 已更新；应用：docker run --rm -v opensca_libpack:/lp -v 宿主staging:/s "
                "alpine sh -c 'cp /s/platform/*.json /lp/current/platform/ && "
                "cp /s/platform/vulndb.sqlite /lp/current/platform/'"
                "（vulndb.sqlite 是 cnVuln 引擎的 SQLite 默认库，必须一并拷贝）",
    }


@celery_app.task
def detection_quality_task():
    """每周检测质量自检（R-17）：恶意检测信号 vs 带标签数据集。

    产物：/app/data/quality/detection-quality.{json,md}。未命中清单（FN 样本）
    是情报补库与模型再训练的固定输入；F1 连续两期下滑应阻断模型/情报发布。
    """
    import os

    # Phase 3i：检测质量自检已由 opensca-go 定时任务接管时，旧 beat 触发的任务直接跳过。
    if (os.getenv("OPENSCA_GO_OWNS_DETECTION_QUALITY") or "").strip().lower() in {
        "1", "true", "yes", "on"
    }:
        return {"status": "skipped", "reason": "detection quality owned by opensca-go"}

    from opensca_scanner.core.quality import detection_quality as dq

    dataset = dq._find_dataset(os.environ.get("OPENSCA_DATASET_DIR", ""))
    libpack = os.environ.get("OPENSCA_LIBPACK_ROOT", "")
    report = dq.evaluate(dataset, libpack, 2)

    # 容器内固定 /app/data/quality；宿主机跑测试用 OPENSCA_QUALITY_OUT_DIR 覆盖
    out_dir = Path(os.environ.get("OPENSCA_QUALITY_OUT_DIR", "/app/data/quality"))
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M")
    (out_dir / f"detection-quality-{stamp}.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    (out_dir / "detection-quality-latest.md").write_text(
        dq.to_markdown(report), encoding="utf-8")
    m = report["metrics"]
    logger.info(
        "检测质量自检完成: F1=%.3f (P=%.3f R=%.3f FP率=%.3f)",
        m["f1"], m["precision"], m["recall"], m["false_positive_rate"],
    )
    return {"status": "completed", "metrics": m, "out_dir": str(out_dir)}


@celery_app.task
def scan_registries_task():
    """定时扫描所有已注册的私有仓库。"""
    # Phase 3l：私有仓库扫描调度已由 opensca-go 接管时，旧 beat 触发的任务直接跳过。
    import os as _os

    if (_os.getenv("OPENSCA_GO_OWNS_SCAN_REGISTRIES") or "").strip().lower() in {
        "1", "true", "yes", "on"
    }:
        return {"skipped": True, "reason": "scan registries owned by opensca-go"}
    from opensca_scanner.service.registry import get_registry_configs_for_celery

    configs = get_registry_configs_for_celery()
    results = []
    for cfg in configs:
        try:
            from opensca_scanner.core.engines.private_registry import scan_registry

            result = scan_registry(
                registry_type=cfg["registry_type"],
                url=cfg["url"],
                username=cfg.get("username", ""),
                password=cfg.get("password", ""),
                token=cfg.get("token", ""),
                repository=cfg.get("repository", ""),
                registry_id=cfg.get("id", ""),
            )
            # G-08：新组件准入评估（恶意库直配 / typosquat 信号 → deny|review|allow），
            # 拦截决策随任务结果落库供审计；代理仓侧的实际阻断由部署方插件消费该决策
            from opensca_scanner.core import runtime_mode
            from opensca_scanner.core.engines.registry_firewall import evaluate_admission

            admission = evaluate_admission(
                result.get("components") or [],
                libpack_root=str(runtime_mode.libpack_root() or ""),
            )
            denied = [d for d in admission["decisions"] if d["decision"] == "deny"]
            if denied:
                logger.warning(
                    "仓库防火墙拦截 %d 个组件（registry=%s）: %s",
                    len(denied), cfg.get("id"),
                    ", ".join(f"{d['name']}@{d['version']}({d['rule']})" for d in denied[:5]),
                )
            results.append({
                "config_id": cfg.get("id"),
                "status": "ok",
                "components": result.get("new_components", 0),
                "admission": admission["summary"],
                "denied": [
                    {"name": d["name"], "version": d["version"], "rule": d["rule"]}
                    for d in denied[:50]
                ],
            })
        except Exception as e:
            results.append({"config_id": cfg.get("id"), "status": "error", "error": str(e)})
    return results


def _now() -> str:
    from datetime import datetime
    return datetime.now().isoformat()
