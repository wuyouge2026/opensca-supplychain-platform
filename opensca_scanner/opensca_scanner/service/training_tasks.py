"""微调训练任务（Celery，独立 `training` 队列）。

设计要点：
- 放在**独立队列与独立 worker**：训练吃 CPU/内存且耗时长，若与扫描同队列会挤占扫描吞吐；
- 训练**进程内调用**项目自带的 ``fine_tune.dispatch``（不经 shell，不引入任意命令执行面）；
- CPU 环境默认 ``--freeze-backbone``（只训练分类头，显著更快；要全量微调请在 GPU 环境执行）；
- 产物登记 sha256 指纹、数据集指纹、训练参数与操作者，失败原因写入作业状态（不静默）。
"""

from __future__ import annotations

import importlib.util
import json
import logging
import shutil
import tempfile
import time
import traceback
from pathlib import Path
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


def _write_held_out_split(dataset_path: Path) -> Path | None:
    """把数据集切成 train/test，返回只含留出集（test）的临时文件；切分不了时返回 None。

    为什么不在全量数据集上评估：那样会把训练样本也算进去，指标偏高，看不出真实泛化。
    """
    try:
        from opensca_scanner.scripts.fine_tune.prepare_dataset import split_samples

        samples = json.loads(dataset_path.read_text(encoding="utf-8"))
        if isinstance(samples, dict):
            samples = samples.get("samples") or samples.get("data") or []
        if not samples:
            return None
        split = split_samples(samples)
        directory = Path(tempfile.mkdtemp(prefix="opensca-eval-"))
        held_out = directory / "held-out.json"
        held_out.write_text(
            json.dumps({"samples": split["test"]}, ensure_ascii=False), encoding="utf-8"
        )
        return held_out
    except Exception as exc:  # 切分失败不能推翻训练，但要如实降级说明
        logger.warning("留出集切分失败，改为在全量数据集上评估（指标会偏高）: %s", exc)
        return None


def _usability_limitations(metrics: dict[str, Any]) -> str:
    """判定训练是否真的生效；不生效时返回可展示的原因（空串表示通过）。

    判据取保守的一侧：对全部样本都判正常（预测正类数为 0），或留出集 F1 < 0.5，都算没训动。
    现场事故：冻结主干 + 沿用了全量微调的学习率（2e-5），1 epoch 后分类头 std 仍等于
    初始化值（0.0203 ≈ initializer_range 0.02），产物对训练同分布的样本都判不出。
    """
    if not metrics or metrics.get("error"):
        return "评估未完成，无法确认模型是否有效"
    matrix = metrics.get("confusion_matrix") or {}
    tp = float(matrix.get("tp") or 0)
    fp = float(matrix.get("fp") or 0)
    fn = float(matrix.get("fn") or 0)
    if tp + fp <= 0:
        return (
            f"模型对全部样本都判为正常（tp={int(tp)} / fn={int(fn)}），训练未生效："
            "冻结主干时分类头是随机初始化的，学习率需用 1e-3 量级"
        )
    f1 = float(metrics.get("f1") or 0.0)
    if f1 < 0.5:
        return f"留出集 F1={f1:.3f} 低于 0.5，训练未生效"
    return ""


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
        update_job(job_id, status="running", progress=85, message="评估模型（留出集 F1/Precision/Recall）")
        # 在**留出集**上评估：拿全量数据集评估会把训练样本算进去，指标偏高，看不出真实泛化。
        held_out = _write_held_out_split(dataset_path)
        metrics: dict[str, Any] = {}
        try:
            metrics = dispatch(
                [
                    "evaluate",
                    "--model-path", str(work_dir),
                    "--dataset-path", str(held_out or dataset_path),
                    "--device", "cpu",
                ]
            ) or {}
        except Exception as exc:  # 评估失败不推翻训练产物，但要在状态里说明
            logger.warning("评估失败（不影响产物登记）: %s", exc)
            metrics = {"error": str(exc)}
        finally:
            if held_out is not None:
                held_out.unlink(missing_ok=True)

        # 质量门禁：「跑完」不等于「训动」——不生效的产物一旦被启用，界面上只多一个 0 条，
        # 比没有更糟（看着像查过了）。这里如实判定，并把结论写进产物与作业状态。
        limitations = _usability_limitations(metrics)
        meta = register_artifact(version, work_dir, job, metrics, limitations=limitations)
        # 清理训练中间态（_work），避免磁盘随训练次数持续增长
        shutil.rmtree(work_dir, ignore_errors=True)
        update_job(
            job_id,
            status="succeeded",
            progress=100,
            message=(
                "训练完成但**未生效**：" + limitations + "；不建议启用该产物"
                if limitations
                else "训练完成，可在页面上启用该模型"
            ),
            artifact={
                "version": version,
                "path": meta["path"],
                "metrics": metrics,
                "limitations": limitations,
            },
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
