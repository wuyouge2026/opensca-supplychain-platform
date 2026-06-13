"""基于 transformers 的恶意包检测微调脚本。"""

import json
import logging
import os

import torch
from datasets import Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    Trainer,
    TrainingArguments,
    EarlyStoppingCallback,
)

logger = logging.getLogger(__name__)


def fine_tune(
    model_name: str = "hfl/chinese-roberta-wwm-ext",
    dataset_path: str = "./data/malicious_dataset.json",
    output_dir: str = "./models/fine-tuned",
    num_epochs: int = 5,
    batch_size: int = 16,
    learning_rate: float = 2e-5,
    use_early_stopping: bool = True,
):
    """执行模型微调。

    Args:
        model_name: 预训练模型名称或路径
        dataset_path: 数据集 JSON 路径
        output_dir: 输出目录
        num_epochs: 训练轮数
        batch_size: 批次大小
        learning_rate: 学习率
        use_early_stopping: 是否使用早停
    """
    # 加载数据集
    with open(dataset_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    samples = data.get("samples", [])
    texts = [
        f"Package: {s['name']}\nDescription: {s.get('description', '')}\nEcosystem: {s.get('ecosystem', '')}"
        for s in samples
    ]
    labels = [s["label"] for s in samples]

    # 分词
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    encodings = tokenizer(texts, truncation=True, padding=True, max_length=256)

    dataset = Dataset.from_dict({
        "input_ids": encodings["input_ids"],
        "attention_mask": encodings["attention_mask"],
        "labels": labels,
    })
    dataset = dataset.train_test_split(test_size=0.2)

    # 模型
    model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=2)

    # 训练参数
    training_args = TrainingArguments(
        output_dir=output_dir,
        num_train_epochs=num_epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        learning_rate=learning_rate,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        logging_dir=os.path.join(output_dir, "logs"),
        report_to="none",
    )

    # Trainer
    callbacks = [EarlyStoppingCallback(early_stopping_patience=2)] if use_early_stopping else []
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=dataset["train"],
        eval_dataset=dataset["test"],
        callbacks=callbacks,
    )

    # 训练
    trainer.train()

    # 保存
    model.save_pretrained(output_dir)
    tokenizer.save_pretrained(output_dir)
    logger.info(f"模型已保存到 {output_dir}")


def compute_metrics(eval_pred):
    """计算评估指标。"""
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

    logits, labels = eval_pred
    predictions = logits.argmax(axis=-1)
    return {
        "accuracy": accuracy_score(labels, predictions),
        "f1": f1_score(labels, predictions, average="binary"),
        "precision": precision_score(labels, predictions, average="binary"),
        "recall": recall_score(labels, predictions, average="binary"),
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    fine_tune()
