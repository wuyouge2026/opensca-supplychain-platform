"""Fine-tune a malicious package sequence classifier with transformers."""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
from typing import Any

from opensca_scanner.scripts.fine_tune.prepare_dataset import sample_to_text, split_samples

logger = logging.getLogger(__name__)


def effective_learning_rate(learning_rate: float, freeze_backbone: bool) -> float:
    """冻结主干（只训分类头）时把学习率抬到 1e-3 量级；用户显式给了大值就不动。

    为什么要抬：冻结主干时分类头是**随机初始化**的，而 2e-5 这种全量微调的步长在几百步内
    根本推不动它——现场实测 1 epoch / 2e-5 训完，分类头 std 仍等于初始化值
    （0.0203 ≈ initializer_range 0.02），产物对**训练同分布**的样本都判不出（F1=0，全判正常）。
    """
    if freeze_backbone and learning_rate < 1e-3:
        logger.warning(
            "冻结主干但学习率仅 %s：分类头是随机初始化的，已自动提升到 1e-3（头训练常用量级）",
            learning_rate,
        )
        return 1e-3
    return learning_rate


def _load_samples(dataset_path: str | Path) -> list[dict[str, Any]]:
    with Path(dataset_path).open(encoding="utf-8") as f:
        data = json.load(f)
    samples = data.get("samples", data if isinstance(data, list) else [])
    if not isinstance(samples, list):
        raise ValueError(f"Dataset must contain a samples list: {dataset_path}")
    if not samples:
        raise ValueError(f"Dataset is empty: {dataset_path}")
    return samples


def _build_dataset(samples: list[dict[str, Any]], tokenizer: Any, max_length: int):
    from datasets import Dataset

    labels = [int(sample["label"]) for sample in samples]
    texts = [sample_to_text(sample) for sample in samples]
    encodings = tokenizer(texts, truncation=True, padding=True, max_length=max_length)
    return Dataset.from_dict(
        {
            "input_ids": encodings["input_ids"],
            "attention_mask": encodings["attention_mask"],
            "labels": labels,
        }
    )


def _compute_metrics(eval_pred: Any) -> dict[str, float]:
    import numpy as np
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

    logits, labels = eval_pred
    predictions = np.argmax(logits, axis=-1)
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "f1": float(f1_score(labels, predictions, average="binary", zero_division=0)),
        "precision": float(precision_score(labels, predictions, average="binary", zero_division=0)),
        "recall": float(recall_score(labels, predictions, average="binary", zero_division=0)),
    }


def _training_arguments(**kwargs: Any):
    """Create TrainingArguments across transformers versions.

    不同版本的参数名会变（如 evaluation_strategy→eval_strategy，新版本又移除了 warmup_ratio）。
    因此按目标类的实际签名收敛：已知改名做映射，不支持的参数丢弃并告警，
    避免整段训练因为一个参数名而直接失败。
    """
    import inspect

    from transformers import TrainingArguments

    parameters = set(inspect.signature(TrainingArguments.__init__).parameters)
    renamed = {"evaluation_strategy": "eval_strategy"}
    for old, new in renamed.items():
        if old in kwargs and old not in parameters and new in parameters:
            kwargs[new] = kwargs.pop(old)
    unsupported = sorted(key for key in kwargs if key not in parameters)
    for key in unsupported:
        kwargs.pop(key)
    if unsupported:
        logger.warning(
            "当前 transformers 不支持以下训练参数，已忽略（不设默认调度器）: %s",
            ", ".join(unsupported),
        )
    return TrainingArguments(**kwargs)


def fine_tune(
    model_name: str = "hfl/chinese-roberta-wwm-ext",
    dataset_path: str = "./data/malicious_dataset.json",
    output_dir: str = "./models/fine-tuned",
    validation_path: str | None = None,
    num_epochs: float = 5,
    batch_size: int = 16,
    learning_rate: float = 2e-5,
    max_length: int = 256,
    weight_decay: float = 0.01,
    warmup_ratio: float = 0.06,
    seed: int = 42,
    use_early_stopping: bool = True,
    early_stopping_patience: int = 2,
    freeze_backbone: bool = False,
    fp16: bool = False,
    test_size: float = 0.2,
) -> dict[str, Any]:
    """Fine-tune and save a binary malicious package classifier.

    ``model_name`` may be a Hugging Face model id such as
    ``hfl/chinese-roberta-wwm-ext`` or a local model directory.
    """
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        EarlyStoppingCallback,
        Trainer,
        set_seed,
    )

    set_seed(seed)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    tokenizer = AutoTokenizer.from_pretrained(model_name)
    all_samples = _load_samples(dataset_path)
    if validation_path:
        train_samples = all_samples
        eval_samples = _load_samples(validation_path)
    else:
        split = split_samples(all_samples, test_size=test_size, val_size=0.0, seed=seed)
        train_samples = split["train"]
        eval_samples = split["test"]

    train_dataset = _build_dataset(train_samples, tokenizer, max_length=max_length)
    eval_dataset = _build_dataset(eval_samples, tokenizer, max_length=max_length)

    model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=2)

    if freeze_backbone:
        base_model = getattr(model, model.base_model_prefix, None)
        if base_model is not None:
            for param in base_model.parameters():
                param.requires_grad = False
            logger.info("Backbone frozen; training classification head only.")
            learning_rate = effective_learning_rate(learning_rate, freeze_backbone)

    metric_name = "f1"
    training_args = _training_arguments(
        output_dir=str(output),
        num_train_epochs=num_epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        learning_rate=learning_rate,
        weight_decay=weight_decay,
        warmup_ratio=warmup_ratio,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model=metric_name,
        greater_is_better=True,
        logging_dir=os.path.join(output_dir, "logs"),
        logging_steps=20,
        report_to="none",
        seed=seed,
        fp16=fp16,
    )

    callbacks = []
    if use_early_stopping:
        callbacks.append(EarlyStoppingCallback(early_stopping_patience=early_stopping_patience))

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        eval_dataset=eval_dataset,
        callbacks=callbacks,
        compute_metrics=_compute_metrics,
    )

    logger.info(
        "Starting fine-tune: model=%s train=%s eval=%s output=%s",
        model_name,
        len(train_dataset),
        len(eval_dataset),
        output_dir,
    )
    train_result = trainer.train()
    metrics = trainer.evaluate()

    trainer.save_model(str(output))
    tokenizer.save_pretrained(str(output))

    metadata = {
        "base_model": model_name,
        "train_dataset": str(dataset_path),
        "validation_dataset": str(validation_path or ""),
        "train_samples": len(train_dataset),
        "eval_samples": len(eval_dataset),
        "max_length": max_length,
        "threshold": 0.8,
        # 记下**实际生效**的学习率：冻结主干时会自动抬到 1e-3，元数据不写清楚就无法复盘
        "learning_rate": float(learning_rate),
        "freeze_backbone": bool(freeze_backbone),
        "metrics": {key: float(value) for key, value in metrics.items() if isinstance(value, (int, float))},
        "train_metrics": {
            key: float(value)
            for key, value in train_result.metrics.items()
            if isinstance(value, (int, float))
        },
    }
    with (output / "opensca_finetune_metadata.json").open("w", encoding="utf-8") as f:
        json.dump(metadata, f, ensure_ascii=False, indent=2)

    logger.info("Fine-tuned model saved to %s", output)
    return metadata


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fine-tune the OpenSCA malicious package NLP model.")
    parser.add_argument("--model-name", "--base-model", default="hfl/chinese-roberta-wwm-ext")
    parser.add_argument("--dataset-path", "--train-data", default="./data/malicious_dataset.json")
    parser.add_argument("--validation-path", "--validation-data")
    parser.add_argument("--output-dir", default="./models/fine-tuned")
    parser.add_argument("--num-epochs", type=float, default=5)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--warmup-ratio", type=float, default=0.06)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--early-stopping", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--early-stopping-patience", type=int, default=2)
    parser.add_argument("--freeze-backbone", action="store_true")
    parser.add_argument("--fp16", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = build_arg_parser().parse_args(argv)
    return fine_tune(
        model_name=args.model_name,
        dataset_path=args.dataset_path,
        validation_path=args.validation_path,
        output_dir=args.output_dir,
        num_epochs=args.num_epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        weight_decay=args.weight_decay,
        warmup_ratio=args.warmup_ratio,
        seed=args.seed,
        use_early_stopping=args.early_stopping,
        early_stopping_patience=args.early_stopping_patience,
        freeze_backbone=args.freeze_backbone,
        fp16=args.fp16,
        test_size=args.test_size,
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")
    result = main()
    print(json.dumps(result, ensure_ascii=False, indent=2))
