"""模型管理：数据集校验、微调作业、模型产物登记与启用。

安全设计（与审计报告一致）：
- 数据集**仅接受结构化文本**（CSV/JSON/JSONL），不做任何反序列化（不涉及 pickle）；
- 训练通过**进程内调用**项目自带的 ``fine_tune.dispatch`` 完成，参数由服务端白名单校验，
  不接受任意脚本路径或任意命令行参数（不引入代码执行面）；
- 产物统一落在服务端固定目录 ``<data>/models/<version>``，登记文件 sha256、数据集指纹、
  训练参数与操作者；
- 「启用」= 改写全局 ``ai_model_path``（可切换到任一已登记版本，等价于回滚）。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ── 白名单参数（服务端构造命令，前端不能传入任意参数） ──────────────
TRAINING_PARAM_LIMITS: dict[str, tuple[float, float]] = {
    "num_epochs": (1, 5),
    "batch_size": (2, 64),
    "learning_rate": (1e-6, 1e-3),
    "max_length": (64, 512),
}
DEFAULT_TRAINING_PARAMS: dict[str, Any] = {
    "num_epochs": 1,
    "batch_size": 4,
    "learning_rate": 2e-5,
    "max_length": 128,
}
#: 允许的基础模型（避免任意远端模型名触发外网下载）
ALLOWED_BASE_MODELS = frozenset(
    {
        "hfl/chinese-roberta-wwm-ext",
        "/models/chinese-roberta-wwm-ext",
    }
)

MAX_DATASET_BYTES = 50 * 1024 * 1024

_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _data_root() -> Path:
    """可写数据根目录（与应用其它持久化数据同卷）。"""
    root = Path(os.environ.get("DATA_DIR", "data")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def datasets_dir() -> Path:
    path = _data_root() / "datasets"
    path.mkdir(parents=True, exist_ok=True)
    return path


def jobs_dir() -> Path:
    path = _data_root() / "training_jobs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def models_dir() -> Path:
    path = _data_root() / "models"
    path.mkdir(parents=True, exist_ok=True)
    return path


# ── 数据集 ────────────────────────────────────────────────


def parse_dataset_bytes(raw: bytes, filename: str) -> list[dict[str, Any]]:
    """解析上传的数据集为样本列表（CSV/JSON/JSONL）。

    仅做结构化解析，不做反序列化，避免不可信输入触发代码执行。

    Args:
        raw: 文件字节
        filename: 原始文件名（用于判断格式）

    Returns:
        样本字典列表

    Raises:
        ValueError: 格式不受支持或内容无法解析
    """
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        raise ValueError("数据集内容为空")
    suffix = Path(filename or "").suffix.lower()
    if suffix in (".jsonl", ".ndjson"):
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    elif suffix == ".csv":
        import csv
        import io

        records = list(csv.DictReader(io.StringIO(text)))
    elif suffix == ".json":
        data = json.loads(text)
        records = data.get("samples", data) if isinstance(data, dict) else data
    else:
        # 未知扩展名：按 JSON 尝试，其次按 JSONL
        try:
            data = json.loads(text)
            records = data.get("samples", data) if isinstance(data, dict) else data
        except json.JSONDecodeError:
            records = [json.loads(line) for line in text.splitlines() if line.strip()]
    if not isinstance(records, list) or not records:
        raise ValueError("数据集不包含任何样本")
    return records


def validate_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """按训练脚本的既有规则校验样本并给出统计。

    Returns:
        含 total / positive / negative / invalid 与错误示例的统计字典

    Raises:
        ValueError: 有效样本过少或正负样本缺失
    """
    from opensca_scanner.scripts.fine_tune.prepare_dataset import normalize_sample

    normalized: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            errors.append(f"第 {index + 1} 条不是对象")
            continue
        try:
            normalized.append(normalize_sample(record))
        except Exception as exc:  # 单条不合格不应中断整体统计
            errors.append(f"第 {index + 1} 条: {exc}")
    positive = sum(1 for sample in normalized if int(sample.get("label", 0)) == 1)
    negative = len(normalized) - positive
    if len(normalized) < 10:
        raise ValueError(f"有效样本过少（{len(normalized)} 条，至少 10 条）：{errors[:3]}")
    if positive == 0 or negative == 0:
        raise ValueError(f"正负样本必须同时存在（恶意 {positive} 条 / 正常 {negative} 条）")
    return {
        "total": len(records),
        "valid": len(normalized),
        "positive": positive,
        "negative": negative,
        "invalid": len(errors),
        "errors": errors[:10],
    }


def import_dataset(filename: str, raw: bytes, actor: str) -> dict[str, Any]:
    """校验并落盘一个数据集。

    Args:
        filename: 原始文件名（用于判断格式与展示）
        raw: 文件字节
        actor: 操作者（由调用方声明，用于审计追溯）

    Returns:
        数据集元数据（含 id、统计、sha256）

    Raises:
        ValueError: 体积或内容不满足要求
    """
    if len(raw) > MAX_DATASET_BYTES:
        raise ValueError(f"数据集过大（上限 {MAX_DATASET_BYTES // 1024 // 1024}MB）")
    records = parse_dataset_bytes(raw, filename)
    stats = validate_records(records)
    dataset_id = f"ds_{time.strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:6]}"
    target = datasets_dir() / dataset_id
    target.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(raw).hexdigest()
    payload = {"samples": records}
    (target / "dataset.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    meta = {
        "dataset_id": dataset_id,
        "filename": Path(filename or "dataset.json").name,
        "sha256": digest,
        "size": len(raw),
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "created_by": actor,
        "stats": stats,
    }
    (target / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    logger.info("数据集已导入: %s（有效 %s 条）", dataset_id, stats["valid"])
    return meta


def list_datasets() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for meta_path in sorted(datasets_dir().glob("*/meta.json")):
        try:
            items.append(json.loads(meta_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return sorted(items, key=lambda item: item.get("dataset_id", ""), reverse=True)


def get_dataset(dataset_id: str) -> dict[str, Any]:
    """读取数据集元数据。

    Raises:
        ValueError: 不存在
    """
    if not _VERSION_RE.match(dataset_id or ""):
        raise ValueError("数据集 id 不合法")
    meta_path = datasets_dir() / dataset_id / "meta.json"
    if not meta_path.is_file():
        raise ValueError(f"数据集不存在: {dataset_id}")
    return json.loads(meta_path.read_text(encoding="utf-8"))


# ── 训练作业 ──────────────────────────────────────────────


def _normalize_params(params: dict[str, Any] | None) -> dict[str, Any]:
    """白名单校验并归一化训练参数。"""
    result = dict(DEFAULT_TRAINING_PARAMS)
    for key, value in (params or {}).items():
        if key not in TRAINING_PARAM_LIMITS:
            raise ValueError(f"不支持的训练参数: {key}")
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"参数 {key} 需要数值") from exc
        low, high = TRAINING_PARAM_LIMITS[key]
        if number < low or number > high:
            raise ValueError(f"参数 {key} 需在 {low}~{high} 之间")
        result[key] = int(number) if key in ("num_epochs", "batch_size", "max_length") else number
    return result


def submit_training_job(
    dataset_id: str,
    params: dict[str, Any] | None,
    actor: str,
    base_model: str = "",
) -> dict[str, Any]:
    """提交微调作业到 Celery（training 队列）。

    Args:
        dataset_id: 已导入的数据集 id
        params: 训练参数（仅白名单键）
        actor: 操作者
        base_model: 基础模型名（须在白名单内）

    Returns:
        作业元数据（含 job_id、status=queued）

    Raises:
        ValueError: 参数非法或数据集不存在
    """
    meta = get_dataset(dataset_id)
    normalized = _normalize_params(params)
    model_name = (base_model or "").strip() or "/models/chinese-roberta-wwm-ext"
    if model_name not in ALLOWED_BASE_MODELS:
        raise ValueError(f"基础模型不在允许列表内: {model_name}")

    job_id = f"job_{time.strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:6]}"
    job = {
        "job_id": job_id,
        "dataset_id": dataset_id,
        "dataset_sha256": meta.get("sha256", ""),
        "dataset_stats": meta.get("stats", {}),
        "params": normalized,
        "base_model": model_name,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "created_by": actor,
        "status": "queued",
        "progress": 0,
        "message": "已入队，等待训练 worker",
        "artifact": None,
    }
    _write_job(job)
    try:
        from opensca_scanner.service.celery_app import celery_app

        celery_app.send_task(
            "opensca_scanner.training.train",
            kwargs={"job_id": job_id},
            queue="training",
        )
    except Exception as exc:  # Broker 不可用等情况：明确失败，不静默
        job.update(status="failed", message=f"作业入队失败: {exc}")
        _write_job(job)
        raise ValueError(job["message"]) from exc
    logger.info("训练作业已入队: %s（数据集 %s）", job_id, dataset_id)
    return job


def _write_job(job: dict[str, Any]) -> None:
    (jobs_dir() / f"{job['job_id']}.json").write_text(
        json.dumps(job, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def update_job(job_id: str, **changes: Any) -> dict[str, Any]:
    """更新作业状态（供 Celery 任务回调）。"""
    job = get_job(job_id)
    job.update(changes)
    _write_job(job)
    return job


def get_job(job_id: str) -> dict[str, Any]:
    """读取作业元数据。

    Raises:
        ValueError: 不存在
    """
    if not _VERSION_RE.match(job_id or ""):
        raise ValueError("作业 id 不合法")
    path = jobs_dir() / f"{job_id}.json"
    if not path.is_file():
        raise ValueError(f"作业不存在: {job_id}")
    return json.loads(path.read_text(encoding="utf-8"))


def list_jobs() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for path in jobs_dir().glob("*.json"):
        try:
            items.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return sorted(items, key=lambda item: item.get("job_id", ""), reverse=True)


# ── 模型产物 ──────────────────────────────────────────────


def fingerprint_directory(path: Path) -> dict[str, Any]:
    """对产物目录做指纹（文件名 → sha256），用于登记与追溯。

    键一律用 **POSIX 分隔符**（``onnx/model.onnx`` 而非 ``onnx\\model.onnx``）：
    指纹是要跨机器、跨平台比对与入库的（容器内是 Linux、开发机可能是 Windows），
    用平台原生分隔符会让同一份产物在两个平台上算出"不同的文件清单"。
    """
    files: dict[str, str] = {}
    total = 0
    for item in sorted(path.rglob("*")):
        if item.is_file():
            digest = hashlib.sha256()
            with item.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            files[item.relative_to(path).as_posix()] = digest.hexdigest()
            total += item.stat().st_size
    return {"files": files, "file_count": len(files), "total_bytes": total}


#: 推理所需文件白名单（登记产物时只保留这些，避免把 optimizer/checkpoint 一并带进产物）
INFERENCE_FILE_PATTERNS = (
    "*.safetensors",
    "pytorch_model*.bin",
    "config.json",
    "generation_config.json",
    "tokenizer*.json",
    "vocab*.json",
    "vocab*.txt",
    "merges.txt",
    "special_tokens_map.json",
    "added_tokens.json",
    "opensca_finetune_metadata.json",
    "onnx/*.onnx",
    "onnx/*.json",
    "onnx/*.txt",
)

#: 训练中间态目录（不进入产物）
TRAINING_STATE_PREFIXES = ("checkpoint-", "runs-", "_work")

#: 训练中间态文件（不进入产物）
TRAINING_STATE_FILES = frozenset(
    {
        "optimizer.pt",
        "optimizer.bin",
        "scheduler.pt",
        "rng_state.pth",
        "trainer_state.json",
        "training_args.bin",
    }
)


def _is_inference_file(relative: str) -> bool:
    """判断相对路径是否属于推理所需文件（先排除训练中间态，再按白名单匹配）。"""
    from fnmatch import fnmatch

    normalized = relative.replace("\\", "/")
    if normalized.startswith(TRAINING_STATE_PREFIXES):
        return False
    if any(part in TRAINING_STATE_FILES for part in normalized.split("/")):
        return False
    return any(fnmatch(normalized, pattern) for pattern in INFERENCE_FILE_PATTERNS)


def copy_inference_files(source: Path, target: Path) -> tuple[list[str], list[str]]:
    """只复制推理所需文件（节省空间：实测可把产物从 ~800MB 降到 ~400MB 以内）。

    Args:
        source: 训练输出目录
        target: 产物目录

    Returns:
        （已复制文件相对路径, 被排除文件相对路径）
    """
    copied: list[str] = []
    excluded: list[str] = []
    for item in sorted(source.rglob("*")):
        if not item.is_file():
            continue
        relative = item.relative_to(source).as_posix()
        if _is_inference_file(relative):
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, destination)
            copied.append(relative)
        else:
            excluded.append(relative)
    return copied, excluded


#: 合成数据集的模板命名（平台自带示例数据就是这种形态）
_SYNTHETIC_NAME = re.compile(r"^(?:evil|good)-pkg-\d+$", re.IGNORECASE)


def recommended_threshold(metrics: dict[str, Any] | None) -> float | None:
    """从评估结果里取推荐的判定阈值（阈值扫描的最优点）。

    为什么必须随产物带走：判定阈值是**模型相关**的。同一个 0.8 在模板数据集上“够用”，
    在真实数据模型上却把大半恶意包挡在门外（实测同一批留出样本：0.8 阈值 recall 0.41，
    0.5 阈值 recall 0.76）。训练既然已经算了扫描，就把结论交给启用方，而不是让人凭感觉调。
    """
    sweep = (metrics or {}).get("threshold_sweep") or {}
    best = sweep.get("best") or {}
    value = best.get("threshold")
    return float(value) if isinstance(value, (int, float)) else None


def dataset_kind(dataset_id: Any) -> str:
    """判断数据集是「合成模板」还是「真实样本」；拿不准一律 unknown。

    为什么要标注：模板数据（名字形如 evil-pkg-N + 两段固定描述）训出来的模型在留出集上能拿
    满分，却对真实恶意包几乎没有泛化能力。不标来源，界面上的「已启用」会被读成「有检出能力」。

    判据保守（宁可 unknown 也不误标）：
      - synthetic：名字几乎全是模板形态（>=90%）且描述种类 <= 3
      - real：没有模板命名，且描述种类 >= 20
      - 其它：unknown
    """
    if not dataset_id:
        return "unknown"
    path = datasets_dir() / str(dataset_id) / "dataset.json"
    if not path.is_file():
        return "unknown"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return "unknown"
    samples = data.get("samples") if isinstance(data, dict) else data
    if not isinstance(samples, list) or not samples:
        return "unknown"
    rows = [row for row in samples if isinstance(row, dict)]
    if not rows:
        return "unknown"
    names = [str(row.get("name") or "") for row in rows]
    descriptions = {str(row.get("description") or "").strip() for row in rows}
    template_hits = sum(1 for name in names if _SYNTHETIC_NAME.match(name))
    if template_hits / len(names) >= 0.9 and len(descriptions) <= 3:
        return "synthetic"
    if template_hits == 0 and len(descriptions) >= 20:
        return "real"
    return "unknown"


def register_artifact(
    version: str,
    source_dir: Path,
    job: dict[str, Any],
    metrics: dict[str, Any],
    limitations: str = "",
) -> dict[str, Any]:
    """登记训练产物（**只保留推理所需文件**，含指纹与元数据）。"""
    if not _VERSION_RE.match(version or ""):
        raise ValueError("产物版本名不合法")
    target = models_dir() / version
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    copied, excluded = copy_inference_files(source_dir, target)
    if not copied:
        raise ValueError("训练产物中没有可登记的推理文件（请检查训练输出目录）")
    meta = {
        "version": version,
        "path": str(target),
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "created_by": job.get("created_by", ""),
        "job_id": job.get("job_id", ""),
        "dataset_id": job.get("dataset_id", ""),
        "dataset_sha256": job.get("dataset_sha256", ""),
        # 训练数据来源与适用边界：模板合成数据训出来的模型在留出集上能拿满分，却对真实恶意包
        # 没有泛化能力。不标注来源，界面上的「已启用」就会被读成「有真实检出能力」。
        "dataset_kind": dataset_kind(job.get("dataset_id")),
        "limitations": limitations or "",
        # 训练作业其实已经算过阈值扫描，但一直没人用它：本模型的恶意概率整体偏低——同一批留出
        # 样本在 0.8 下 recall 0.41，0.5 下 0.76。沿用旧默认会把“能查出来”变成“查不出来”。
        # 把扫描出的最优阈值随产物带走，启用时照它配 ai_threshold。
        "recommended_threshold": recommended_threshold(metrics),
        "params": job.get("params", {}),
        "base_model": job.get("base_model", ""),
        "metrics": metrics or {},
        "fingerprint": fingerprint_directory(target),
        "inference_only": True,
        "copied_files": copied,
        "excluded_files": excluded[:50],
        "excluded_count": len(excluded),
    }
    (target / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    logger.info("模型产物已登记: %s", version)
    return meta


def list_artifacts() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for meta_path in sorted(models_dir().glob("*/meta.json")):
        try:
            items.append(json.loads(meta_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return sorted(items, key=lambda item: item.get("created_at", ""), reverse=True)


def get_artifact(version: str) -> dict[str, Any]:
    """读取产物元数据。

    Raises:
        ValueError: 不存在
    """
    if not _VERSION_RE.match(version or ""):
        raise ValueError("产物版本名不合法")
    meta_path = models_dir() / version / "meta.json"
    if not meta_path.is_file():
        raise ValueError(f"模型产物不存在: {version}")
    return json.loads(meta_path.read_text(encoding="utf-8"))

def export_onnx_for_artifact(version: str, quantize: str = "") -> dict[str, Any]:
    """把已登记产物导出为 ONNX（写入产物目录的 ``onnx/``，并刷新指纹与元数据）。

    为什么在产物目录内导出：ONNX 与 tokenizer 一起随产物交付/启用，推理侧只需一个目录；
    导出后重新计算指纹，保证"登记内容 = 实际文件"。

    Args:
        version: 产物版本名
        quantize: 传 ``int8`` 时额外做 INT8 动态量化，并与 FP32 版本做一致性对比

    Returns:
        更新后的产物元数据（含 ``onnx`` 信息）

    Raises:
        ValueError: 产物不存在、目录缺失或导出失败
    """
    meta = get_artifact(version)
    target = Path(meta["path"])
    if not target.is_dir():
        raise ValueError(f"产物目录不存在: {target}")
    try:
        from opensca_scanner.scripts.fine_tune.export_onnx import export_to_onnx

        export_to_onnx(str(target))
    except Exception as exc:  # 导出失败要给出原因，不能静默
        raise ValueError(f"ONNX 导出失败: {exc}") from exc

    onnx_dir = target / "onnx"
    if not _wants_int8(quantize):
        # 显式导出 FP32：清理上一次的量化态，避免元数据与磁盘文件不一致
        meta.pop("quantization", None)
        meta["onnx_variant"] = "fp32"
    else:
        fp32_before = (onnx_dir / "model.onnx").stat().st_size if (onnx_dir / "model.onnx").is_file() else 0
        meta["onnx_fp32_size_before_quantize"] = fp32_before
        try:
            from onnxruntime.quantization import QuantType, quantize_dynamic

            quantize_dynamic(
                model_input=str(onnx_dir / "model.onnx"),
                model_output=str(onnx_dir / "model.int8.onnx"),
                weight_type=QuantType.QInt8,
            )
        except Exception as exc:  # 量化失败不影响 FP32 产物
            meta["quantization"] = {"error": f"INT8 量化失败: {exc}"}
        else:
            dataset_path = datasets_dir() / str(meta.get("dataset_id", "")) / "dataset.json"
            if dataset_path.is_file():
                try:
                    meta["quantization"] = _evaluate_onnx_consistency(target, dataset_path)
                except Exception as exc:
                    meta["quantization"] = {"error": f"一致性对比失败: {exc}"}
            else:
                meta["quantization"] = {"error": "原数据集已不存在，未做量化一致性对比"}
            # 用 INT8 版作为推理用的 model.onnx：推理侧（detector）固定读取该文件名，
            # 这样启用后推理真正走量化模型；FP32 权重仍以 safetensors 保留作回退。
            fp32_path = onnx_dir / "model.onnx"
            int8_path = onnx_dir / "model.int8.onnx"
            if int8_path.is_file():
                os.replace(str(int8_path), str(fp32_path))
                meta["onnx_variant"] = "int8"

    files = sorted(item.name for item in onnx_dir.glob("*") if item.is_file())
    if not files:
        raise ValueError("ONNX 导出未产生文件")
    meta["onnx"] = {
        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "files": files,
        "file_sizes": {
            name: (onnx_dir / name).stat().st_size for name in files
        },
    }
    meta["fingerprint"] = fingerprint_directory(target)
    (target / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    logger.info("产物 %s 已导出 ONNX（%d 个文件）", version, len(files))
    return meta

def _wants_int8(quantize: str) -> bool:
    """是否要求 INT8 动态量化。"""
    return (quantize or "").strip().lower() in {"int8", "1", "true", "yes", "on"}


def _evaluate_onnx_consistency(
    target: Path,
    dataset_path: Path,
    max_samples: int = 200,
    threshold: float = 0.8,
) -> dict[str, Any]:
    """用同一批样本对比 FP32 与 INT8 ONNX 的判定一致性。

    为什么这样做：量化（weight_type=QInt8）会引入数值误差，必须能量化"差了多少"再决定是否启用。
    评估样本取自该产物**自己的训练数据集**（最多 ``max_samples`` 条），因此**仅可用于
    "量化前后是否一致"的对比，不代表泛化性能**——这一点写入返回值，避免被误读。

    Args:
        target: 产物目录（含 ``onnx/model.onnx`` 与 ``onnx/model.int8.onnx``）
        dataset_path: 该产物的数据集文件
        max_samples: 最多评估多少条
        threshold: 判定阈值（与推理侧默认一致）

    Returns:
        含 fp32/int8 指标与不一致条数的字典

    Raises:
        ValueError: ONNX 文件缺失、数据集为空或推理失败
    """
    import numpy as np
    import onnxruntime as ort
    from transformers import AutoTokenizer

    from opensca_scanner.scripts.fine_tune.prepare_dataset import sample_to_text

    onnx_dir = target / "onnx"
    fp32_path = onnx_dir / "model.onnx"
    int8_path = onnx_dir / "model.int8.onnx"
    if not fp32_path.is_file() or not int8_path.is_file():
        raise ValueError("缺少 ONNX 文件，无法做一致性对比")

    samples = json.loads(dataset_path.read_text(encoding="utf-8")).get("samples", [])[:max_samples]
    if not samples:
        raise ValueError("数据集为空，无法做一致性对比")

    tokenizer = AutoTokenizer.from_pretrained(str(onnx_dir))
    sessions = {
        "fp32": ort.InferenceSession(str(fp32_path), providers=["CPUExecutionProvider"]),
        "int8": ort.InferenceSession(str(int8_path), providers=["CPUExecutionProvider"]),
    }

    predictions: dict[str, list[int]] = {"fp32": [], "int8": []}
    labels: list[int] = []
    for sample in samples:
        encoded = tokenizer(
            sample_to_text(sample),
            return_tensors="np",
            truncation=True,
            max_length=256,
            padding="max_length",
        )
        labels.append(int(sample.get("label", 0)))
        for name, session in sessions.items():
            logits = np.asarray(
                session.run(
                    ["logits"],
                    {
                        "input_ids": encoded["input_ids"],
                        "attention_mask": encoded["attention_mask"],
                    },
                )[0]
            )
            shifted = logits - logits.max(axis=-1, keepdims=True)
            probs = np.exp(shifted) / np.exp(shifted).sum(axis=-1, keepdims=True)
            predictions[name].append(1 if float(probs[0, 1]) > threshold else 0)

    result: dict[str, Any] = {
        "threshold": threshold,
        "samples": len(samples),
        "note": "样本来自该产物的训练数据集，仅用于量化前后一致性对比，不代表泛化性能",
    }
    for name in ("fp32", "int8"):
        result[name] = _binary_metrics(predictions[name], labels)
    result["disagreements"] = sum(
        1 for left, right in zip(predictions["fp32"], predictions["int8"], strict=False) if left != right
    )
    return result


def _binary_metrics(predictions: list[int], labels: list[int]) -> dict[str, float]:
    """二分类指标（正类=恶意）。"""
    tp = sum(1 for pred, label in zip(predictions, labels, strict=False) if pred == 1 and label == 1)
    fp = sum(1 for pred, label in zip(predictions, labels, strict=False) if pred == 1 and label == 0)
    fn = sum(1 for pred, label in zip(predictions, labels, strict=False) if pred == 0 and label == 1)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "positive_rate": round(sum(predictions) / len(predictions), 4) if predictions else 0.0,
    }


def onnx_zip(version: str, quantize: str = "") -> tuple[Path, str]:
    """把已导出的 ONNX 目录打成 ZIP，返回 ``(临时文件路径, 建议文件名)``。

    为什么要落临时文件而不是在内存里拼：ONNX 动辄数百 MB（fp32 的 chBERT 量级），
    进内存会直接把进程顶爆；调用方（router）负责在回流结束后删掉该临时目录。

    为什么要打包而不是单文件下载：ONNX 是一个目录（模型 + 可能的外部权重 + tokenizer），
    单文件下载会漏文件；文件名带变体（fp32/int8）便于区分。

    Raises:
        ValueError: 产物不存在，或该产物还没导出 ONNX
    """
    meta = get_artifact(version)
    onnx_dir = Path(meta["path"]) / "onnx"
    if not onnx_dir.is_dir() or not any(item.is_file() for item in onnx_dir.rglob("*")):
        raise ValueError("该产物还没导出 ONNX：先执行导出，再下载")

    variant = "-int8" if _wants_int8(quantize) else ""
    filename = f"model-{version}-onnx{variant}.zip"
    archive = Path(tempfile.mkdtemp(prefix="opensca-onnx-")) / filename
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for item in sorted(onnx_dir.rglob("*")):
            if item.is_file():
                # 归档内路径同样用 POSIX 分隔符（zip 规范；Windows 反斜杠会让解包方建出怪名字）
                bundle.write(item, item.relative_to(onnx_dir).as_posix())
    return archive, filename
