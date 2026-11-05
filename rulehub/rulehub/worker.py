"""可选 Celery 执行器。

配置 ``RULEHUB_BROKER_URL``（如 ``redis://redis:6379/2``）后：
- API 进程把同步任务投递到 broker（``POST /channels/{ch}/sync``）；
- 本模块的 worker 进程消费执行（``python -m rulehub worker``）。

适用场景：API 多实例部署 / 同步任务需要独立资源隔离 / 跨机 worker。
未配置 broker 时 API 自动回落进程内线程执行（单实例默认形态）。

注意：worker 与 API 必须共享同一 ``RULEHUB_DATA_DIR``（SQLite + objects 卷）。
"""

from __future__ import annotations

import os

from celery import Celery

from .config import load_settings

_broker = os.getenv("RULEHUB_BROKER_URL", "").strip()
if not _broker:
    raise RuntimeError(
        "RULEHUB_BROKER_URL 未配置：worker 模式需要消息队列地址（如 redis://redis:6379/2）")

settings = load_settings()
settings.ensure_dirs()

celery_app = Celery(
    "rulehub",
    broker=_broker,
    backend=_broker,
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="Asia/Shanghai",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    # 同步任务串行执行即可（避免多任务并发发布同一通道）
    worker_concurrency=1,
    task_default_queue="rulehub",
)


@celery_app.task(name="rulehub.sync_channel")
def sync_channel(channel: str, job_id: int) -> str:
    """执行通道同步任务（由 API 触发投递）。"""
    from .store import Store
    from .sync_job import run_sync_job

    run_sync_job(channel, job_id, load_settings(), Store(load_settings().db_path))
    return "done"
