"""微调训练任务（Celery，独立 `training` 队列）。

设计要点：
- 放在**独立队列与独立 worker**：训练吃 CPU/内存且耗时长，若与扫描同队列会挤占扫描吞吐；
- 训练**进程内调用**项目自带的 ``fine_tune.dispatch``（不经 shell，不引入任意命令执行面）；
- CPU 环境默认 ``--freeze-backbone``（只训练分类头，显著更快；要全量微调请在 GPU 环境执行）；
- 产物登记 sha256 指纹、数据集指纹、训练参数与操作者，失败原因写入作业状态（不静默）。
"""

from __future__ import annotations

import importlib.util
import logging
import shutil
import time
import traceback
from typing import Any

from opensca_scanner.service.celery_app import celery_app
from opensca_scanner.service.model_admin import (
    datasets_dir,
    models_dir,
    register_artifact,
    update_job,
)

logger = logging.getLogger(__name__)

#: 训练依赖（缺失时给出明确指引，而不是抛出难懂的 ImportError）
REQUIRED_MODULES = ("torch", "transformers", "datasets")


def missing_training_deps() -> list[str]:
    """返回缺失的训练依赖模块名。"""
    return [name for name in REQUIRED_MODULES if importlib.util.find_spec(name) is None]


@celery_app.task(
    bind=True,
    name="opensca_scanner.training.train",
    time_limit=int(6 * 3600),
    soft_time_limit=int(6 * 3600 - 60),
)
def train_model(self, job_id: str) -> dict[str, Any]:
    """执行一次微调作业。

    Args:
        job_id: 作业 id（由 model_admin 落盘并投递）

    Returns:
        作业结果摘要
    """
    from opensca_scanner.service.model_admin import get_job

    job = get_job(job_id)
    logger.info("开始训练作业 %s（数据集 %s）", job_id, job.get("dataset_id"))

    missing = missing_training_deps()
    if missing:
        message = (
            "缺少训练依赖：" + ", ".join(missing)
            + "。请以 INSTALL_TRAINING_DEPS=true 重建镜像（本地 CPU 训练约需 1GB 依赖），"
            "或在带 GPU 的训练环境执行后把产物放回模型目录。"
        )
        update_job(job_id, status="failed", progress=100, message=message)
        return {"job_id": job_id, "status": "failed", "message": message}

    update_job(job_id, status="running", progress=10, message="准备训练数据")
    dataset_path = datasets_dir() / str(job["dataset_id"]) / "dataset.json"
    params = job.get("params", {})
    version = f"ft_{time.strftime('%Y%m%d%H%M%S')}"
    work_dir = models_dir() / "_work" / version
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        from opensca_scanner.scripts.fine_tune.cli import dispatch

        update_job(job_id, status="running", progress=20, message="开始微调（CPU，冻结主干）")
        dispatch(
            [
                "train",
                "--model-name", str(job.get("base_model") or "hfl/chinese-roberta-wwm-ext"),
                "--dataset-path", str(dataset_path),
                "--output-dir", str(work_dir),
                "--num-epochs", str(params.get("num_epochs", 1)),
                "--batch-size", str(params.get("batch_size", 4)),
                "--learning-rate", str(params.get("learning_rate", 2e-5)),
                "--max-length", str(params.get("max_length", 128)),
                "--freeze-backbone",
            ]
        )
        update_job(job_id, status="running", progress=85, message="评估模型（F1/Precision/Recall）")
        metrics: dict[str, Any] = {}
        try:
            metrics = dispatch(
                [
                    "evaluate",
                    "--model-path", str(work_dir),
                    "--dataset-path", str(dataset_path),
                    "--device", "cpu",
                ]
            ) or {}
        except Exception as exc:  # 评估失败不推翻训练产物，但要在状态里说明
            logger.warning("评估失败（不影响产物登记）: %s", exc)
            metrics = {"error": str(exc)}

        meta = register_artifact(version, work_dir, job, metrics)
        # 清理训练中间态（_work），避免磁盘随训练次数持续增长
        shutil.rmtree(work_dir, ignore_errors=True)
        update_job(
            job_id,
            status="succeeded",
            progress=100,
            message="训练完成，可在页面上启用该模型",
            artifact={"version": version, "path": meta["path"], "metrics": metrics},
        )
        logger.info("训练作业 %s 完成，产物 %s", job_id, version)
        return {"job_id": job_id, "status": "succeeded", "version": version, "metrics": metrics}
    except Exception as exc:
        detail = traceback.format_exc(limit=3)
        logger.error("训练作业 %s 失败: %s", job_id, exc)
        # 失败现场不保留：失败原因与 traceback 已写入作业状态（避免磁盘堆积）
        shutil.rmtree(work_dir, ignore_errors=True)
        update_job(job_id, status="failed", progress=100, message=f"训练失败: {exc}")
        return {"job_id": job_id, "status": "failed", "message": str(exc), "traceback": detail}
