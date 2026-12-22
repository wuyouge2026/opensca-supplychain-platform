"""Celery 配置（保留边界：仅用于 training-worker 的训练队列）。

旧 Python api/worker/beat 的定时/扫描 Celery 任务已删除，调度由 opensca-go 承接；
本模块只保留 training-worker（queue=training）及 model_admin 投递训练作业所需的最小配置。
"""

import os
from datetime import timedelta

from celery import Celery

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
DATABASE_URL = os.getenv("DATABASE_URL", "")

celery_app = Celery(
    "opensca_scanner",
    broker=REDIS_URL,
    backend=REDIS_URL if not DATABASE_URL else f"db+{DATABASE_URL}",
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="Asia/Shanghai",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=3600,
    task_soft_time_limit=3000,
    worker_max_tasks_per_child=100,
    worker_concurrency=4,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    result_expires=timedelta(days=7),
    task_routes={"opensca_scanner.training.*": {"queue": "training"}},
    imports=("opensca_scanner.service.training_tasks",),
)
