"""Evaluate a fine-tuned malicious package classifier."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
from typing import Any

from opensca_scanner.scripts.fine_tune.prepare_dataset import sample_to_text

logger = logging.getLogger(__name__)


def _load_samples(dataset_path: str | Path) -> list[dict[str, Any]]:
    with Path(dataset_path).open(encoding="utf-8") as f:
        data = json.load(f)
    samples = data.get("samples", data if isinstance(data, list) else [])
    if not isinstance(samples, list) or not samples:
        raise ValueError(f"Dataset must contain a non-empty samples list: {dataset_path}")
    return samples


def _classification_metrics(true_labels: Any, probabilities: Any, threshold: float) -> dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
    )

    pred_labels = (probabilities >= threshold).astype(int)
    matrix = confusion_matrix(true_labels, pred_labels, labels=[0, 1])
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(true_labels, pred_labels)),
        "f1": float(f1_score(true_labels, pred_labels, average="binary", zero_division=0)),
        "precision": float(precision_score(true_labels, pred_labels, average="binary", zero_division=0)),
        "recall": float(recall_score(true_labels, pred_labels, average="binary", zero_division=0)),
        "confusion_matrix": {
            "tn": int(matrix[0, 0]),
            "fp": int(matrix[0, 1]),
            "fn": int(matrix[1, 0]),
            "tp": int(matrix[1, 1]),
        },
    }


def _sweep_thresholds(true_labels: Any, probabilities: Any) -> dict[str, Any]:
    import numpy as np

    candidates = [round(float(value), 2) for value in np.arange(0.5, 0.96, 0.05)]
    results = [_classification_metrics(true_labels, probabilities, threshold) for threshold in candidates]
    best = sorted(
        results,
        key=lambda item: (item["f1"], item["precision"], item["recall"]),
        reverse=True,
    )[0]
    return {"best": best, "candidates": results}


def predict_probabilities(
    model_path: str,
    samples: list[dict[str, Any]],
    batch_size: int = 32,
    max_length: int = 256,
    device: str = "cpu",
) -> list[float]:
    """Run batched inference and return malicious probabilities."""
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(model_path)
    model = AutoModelForSequenceClassification.from_pretrained(model_path)
    model.eval()
    model.to(device)

    texts = [sample_to_text(sample) for sample in samples]
    probabilities: list[float] = []
    with torch.no_grad():
        for i in range(0, len(texts), batch_size):
            batch_texts = texts[i : i + batch_size]
            inputs = tokenizer(
                batch_texts,
                truncation=True,
                padding=True,
                max_length=max_length,
                return_tensors="pt",
            )
            inputs = {key: value.to(device) for key, value in inputs.items()}
            outputs = model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)
            probabilities.extend(probs[:, 1].detach().cpu().numpy().tolist())
    return probabilities


def evaluate(
    model_path: str,
    dataset_path: str,
    threshold: float = 0.8,
    batch_size: int = 32,
    max_length: int = 256,
    device: str = "cpu",
    sweep_thresholds: bool = True,
    output_path: str | None = None,
) -> dict[str, Any]:
    """Evaluate a fine-tuned model on a labeled dataset."""
    import numpy as np

    samples = _load_samples(dataset_path)
    true_labels = np.array([int(sample["label"]) for sample in samples])
    probabilities = np.array(
        predict_probabilities(
            model_path=model_path,
            samples=samples,
            batch_size=batch_size,
            max_length=max_length,
            device=device,
        )
    )

    metrics = _classification_metrics(true_labels, probabilities, threshold)
    result: dict[str, Any] = {
        **metrics,
        "total_samples": int(len(true_labels)),
        "malicious_samples": int(true_labels.sum()),
        "benign_samples": int((1 - true_labels).sum()),
        "model_path": model_path,
        "dataset_path": dataset_path,
    }
    if sweep_thresholds:
        result["threshold_sweep"] = _sweep_thresholds(true_labels, probabilities)

    if output_path:
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)

    logger.info("Evaluation result: %s", result)
    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate a fine-tuned malicious package NLP model.")
    parser.add_argument("--model-path", required=True)
    parser.add_argument("--dataset-path", "--test-data", required=True)
    parser.add_argument("--threshold", type=float, default=0.8)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--output", dest="output_path")
    parser.add_argument("--sweep-thresholds", action=argparse.BooleanOptionalAction, default=True)
    return parser


def main(argv: list[str] | None = None) -> dict[str, Any]:
    args = build_arg_parser().parse_args(argv)
    return evaluate(
        model_path=args.model_path,
        dataset_path=args.dataset_path,
        threshold=args.threshold,
        batch_size=args.batch_size,
        max_length=args.max_length,
        device=args.device,
        sweep_thresholds=args.sweep_thresholds,
        output_path=args.output_path,
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")
    print(json.dumps(main(), ensure_ascii=False, indent=2))
