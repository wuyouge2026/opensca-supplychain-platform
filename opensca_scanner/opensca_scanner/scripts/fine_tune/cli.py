"""Command-line entry points for fine-tuning utilities."""

from __future__ import annotations

import argparse
import json
import logging
import sys

from opensca_scanner.scripts.fine_tune.evaluate import evaluate
from opensca_scanner.scripts.fine_tune.prepare_dataset import prepare_malicious_dataset
from opensca_scanner.scripts.fine_tune.train import fine_tune


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OpenSCA NLP fine-tuning utilities.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    prep = subparsers.add_parser("prepare", help="Prepare labeled dataset files.")
    prep.add_argument("--input")
    prep.add_argument("--malicious-input")
    prep.add_argument("--benign-input")
    prep.add_argument("--output", default="./data/malicious_dataset.json")
    prep.add_argument("--split", action="store_true")
    prep.add_argument("--test-size", type=float, default=0.15)
    prep.add_argument("--val-size", type=float, default=0.15)
    prep.add_argument("--seed", type=int, default=42)
    prep.add_argument("--malicious-samples", type=int, default=500)
    prep.add_argument("--benign-samples", type=int, default=500)

    train = subparsers.add_parser("train", help="Fine-tune a sequence classifier.")
    train.add_argument("--model-name", "--base-model", default="hfl/chinese-roberta-wwm-ext")
    train.add_argument("--dataset-path", "--train-data", default="./data/malicious_dataset.json")
    train.add_argument("--validation-path", "--validation-data")
    train.add_argument("--output-dir", default="./models/fine-tuned")
    train.add_argument("--num-epochs", type=float, default=5)
    train.add_argument("--batch-size", type=int, default=16)
    train.add_argument("--learning-rate", type=float, default=2e-5)
    train.add_argument("--max-length", type=int, default=256)
    train.add_argument("--weight-decay", type=float, default=0.01)
    train.add_argument("--warmup-ratio", type=float, default=0.06)
    train.add_argument("--seed", type=int, default=42)
    train.add_argument("--test-size", type=float, default=0.2)
    train.add_argument("--early-stopping", action=argparse.BooleanOptionalAction, default=True)
    train.add_argument("--early-stopping-patience", type=int, default=2)
    train.add_argument("--freeze-backbone", action="store_true")
    train.add_argument("--fp16", action="store_true")

    eval_parser = subparsers.add_parser("evaluate", help="Evaluate a fine-tuned classifier.")
    eval_parser.add_argument("--model-path", required=True)
    eval_parser.add_argument("--dataset-path", "--test-data", required=True)
    eval_parser.add_argument("--threshold", type=float, default=0.8)
    eval_parser.add_argument("--batch-size", type=int, default=32)
    eval_parser.add_argument("--max-length", type=int, default=256)
    eval_parser.add_argument("--device", default="cpu")
    eval_parser.add_argument("--output")
    eval_parser.add_argument("--sweep-thresholds", action=argparse.BooleanOptionalAction, default=True)

    return parser


def dispatch(argv: list[str] | None = None) -> dict:
    args = build_parser().parse_args(argv)
    if args.command == "prepare":
        return prepare_malicious_dataset(
            output_path=args.output,
            malicious_samples=args.malicious_samples,
            benign_samples=args.benign_samples,
            input_path=args.input,
            malicious_input=args.malicious_input,
            benign_input=args.benign_input,
            split=True if args.split else None,
            test_size=args.test_size,
            val_size=args.val_size,
            seed=args.seed,
        )
    if args.command == "train":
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
    if args.command == "evaluate":
        return evaluate(
            model_path=args.model_path,
            dataset_path=args.dataset_path,
            threshold=args.threshold,
            batch_size=args.batch_size,
            max_length=args.max_length,
            device=args.device,
            sweep_thresholds=args.sweep_thresholds,
            output_path=args.output,
        )
    raise ValueError(f"Unsupported command: {args.command}")


def run(argv: list[str] | None = None) -> int:
    result = dispatch(argv)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> dict:
    return dispatch(argv)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")
    sys.exit(run())
