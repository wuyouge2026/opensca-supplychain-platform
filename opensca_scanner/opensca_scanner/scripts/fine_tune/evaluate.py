"""模型评估脚本，计算 F1/Precision/Recall。"""

import json
import logging

import numpy as np
import torch
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer

logger = logging.getLogger(__name__)


def evaluate(
    model_path: str,
    dataset_path: str,
    threshold: float = 0.5,
    batch_size: int = 32,
) -> dict:
    """评估微调后的模型性能。

    Args:
        model_path: 模型路径
        dataset_path: 测试数据集路径
        threshold: 分类阈值（用于概率判决）
        batch_size: 批大小

    Returns:
        {"f1": float, "precision": float, "recall": float, "accuracy": float}
    """
    # 加载数据集
    with open(dataset_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    samples = data.get("samples", [])
    texts = [
        f"Package: {s['name']}\nDescription: {s.get('description', '')}\nEcosystem: {s.get('ecosystem', '')}"
        for s in samples
    ]
    true_labels = np.array([s["label"] for s in samples])

    # 加载模型
    tokenizer = AutoTokenizer.from_pretrained(model_path)
    model = AutoModelForSequenceClassification.from_pretrained(model_path)
    model.eval()

    # 批量推理
    all_preds = []
    with torch.no_grad():
        for i in range(0, len(texts), batch_size):
            batch_texts = texts[i : i + batch_size]
            inputs = tokenizer(
                batch_texts,
                truncation=True,
                padding=True,
                max_length=256,
                return_tensors="pt",
            )
            outputs = model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)
            preds = (probs[:, 1] > threshold).int().numpy()
            all_preds.extend(preds.tolist())

    pred_labels = np.array(all_preds)

    metrics = {
        "accuracy": float(accuracy_score(true_labels, pred_labels)),
        "f1": float(f1_score(true_labels, pred_labels, average="binary")),
        "precision": float(precision_score(true_labels, pred_labels, average="binary")),
        "recall": float(recall_score(true_labels, pred_labels, average="binary")),
        "total_samples": len(true_labels),
        "malicious_samples": int(true_labels.sum()),
        "benign_samples": int((1 - true_labels).sum()),
    }

    logger.info(f"评估结果: {metrics}")
    return metrics


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    evaluate(model_path="./models/fine-tuned", dataset_path="./data/malicious_dataset.json")
