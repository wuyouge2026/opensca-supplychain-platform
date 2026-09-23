"""Celery 分布式任务队列配置。

提供异步任务执行环境，替代进程内队列。
"""

import os
from datetime import timedelta

from celery import Celery
from celery.schedules import crontab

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
    imports=("opensca_scanner.service.training_tasks",),
)

# ── 定时任务 ─────────────────────────────────

celery_app.conf.beat_schedule = {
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
}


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
def scan_registries_task():
    """定时扫描所有已注册的私有仓库。"""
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
            results.append({"config_id": cfg.get("id"), "status": "ok", "components": result.get("new_components", 0)})
        except Exception as e:
            results.append({"config_id": cfg.get("id"), "status": "error", "error": str(e)})
    return results


def _now() -> str:
    from datetime import datetime
    return datetime.now().isoformat()
