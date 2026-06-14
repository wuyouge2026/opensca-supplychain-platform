"""Prepare labeled datasets for malicious package model fine-tuning.

The training scripts expect records shaped like:

{
  "name": "event-stream",
  "description": "npm package with a known malicious release",
  "ecosystem": "npm",
  "label": 1
}

Inputs may be CSV, JSON, or JSONL. JSON can be either a list of records or an
object containing a ``samples``/``data``/``records`` list.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import random
from collections import Counter
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

NAME_KEYS = ("name", "package", "package_name", "component_name", "product")
DESCRIPTION_KEYS = ("description", "summary", "details", "title")
ECOSYSTEM_KEYS = ("ecosystem", "language", "source", "registry")
VENDOR_KEYS = ("vendor", "maintainer", "author", "publisher")
LABEL_KEYS = ("label", "is_malicious", "malicious", "target", "class")


def _first_value(record: dict[str, Any], keys: tuple[str, ...], default: Any = "") -> Any:
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
    return default


def parse_label(value: Any) -> int:
    """Normalize common binary label formats into 0/1."""
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        if value in (0, 1):
            return value
    if isinstance(value, float):
        if value in (0.0, 1.0):
            return int(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "y", "malicious", "bad", "positive"}:
            return 1
        if normalized in {"0", "false", "no", "n", "benign", "good", "negative", "normal"}:
            return 0
    raise ValueError(f"Unsupported label value: {value!r}")


def normalize_sample(record: dict[str, Any], forced_label: int | None = None) -> dict[str, Any]:
    """Convert a raw source record to the canonical training schema."""
    name = str(_first_value(record, NAME_KEYS)).strip()
    if not name:
        raise ValueError("Sample is missing package name")

    if forced_label is None:
        raw_label = _first_value(record, LABEL_KEYS, None)
        if raw_label is None:
            raise ValueError(f"Sample {name!r} is missing label")
        label = parse_label(raw_label)
    else:
        label = parse_label(forced_label)

    sample = {
        "name": name,
        "description": str(_first_value(record, DESCRIPTION_KEYS, "")).strip(),
        "ecosystem": str(_first_value(record, ECOSYSTEM_KEYS, "")).strip(),
        "label": label,
    }
    vendor = str(_first_value(record, VENDOR_KEYS, "")).strip()
    if vendor:
        sample["vendor"] = vendor
    return sample


def sample_to_text(sample: dict[str, Any]) -> str:
    """Build the exact text format used by training and runtime inference."""
    parts = [f"Package: {sample.get('name', '')}"]
    description = str(sample.get("description", "")).strip()
    vendor = str(sample.get("vendor", "")).strip()
    ecosystem = str(sample.get("ecosystem", "")).strip()
    if description:
        parts.append(f"Description: {description[:512]}")
    if vendor:
        parts.append(f"Vendor: {vendor}")
    if ecosystem:
        parts.append(f"Ecosystem: {ecosystem}")
    return "\n".join(parts)


def _read_json(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("samples", "data", "records"):
            records = data.get(key)
            if isinstance(records, list):
                return records
        if any(key in data for key in NAME_KEYS):
            return [data]
    raise ValueError(f"Unsupported JSON dataset shape: {path}")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records = []
    with path.open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            text = line.strip()
            if not text:
                continue
            try:
                value = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {path}:{line_no}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"JSONL record at {path}:{line_no} must be an object")
            records.append(value)
    return records


def _read_csv(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_labeled_samples(path: str | Path, forced_label: int | None = None) -> list[dict[str, Any]]:
    """Load and normalize samples from CSV, JSON, or JSONL."""
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(source)

    suffix = source.suffix.lower()
    if suffix == ".csv":
        raw_records = _read_csv(source)
    elif suffix in {".jsonl", ".ndjson"}:
        raw_records = _read_jsonl(source)
    elif suffix == ".json":
        raw_records = _read_json(source)
    else:
        raise ValueError(f"Unsupported dataset file type: {source.suffix}")

    samples = []
    skipped = 0
    for record in raw_records:
        try:
            samples.append(normalize_sample(record, forced_label=forced_label))
        except ValueError as exc:
            skipped += 1
            logger.warning("Skipping invalid sample from %s: %s", source, exc)
    if skipped:
        logger.info("Skipped %s invalid samples from %s", skipped, source)
    return dedupe_samples(samples)


def dedupe_samples(samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate by ecosystem/name/label while preserving input order."""
    seen = set()
    result = []
    for sample in samples:
        key = (
            str(sample.get("ecosystem", "")).lower(),
            str(sample.get("name", "")).lower(),
            int(sample["label"]),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(sample)
    return result


def _augment_demo(base_samples: list[dict[str, Any]], target: int) -> list[dict[str, Any]]:
    if target <= 0:
        return []
    suffixes = ["", "-v2", "-beta", "-next", "-alt", "-fork", "-plus", "-core", "-lite", "-full"]
    result = []
    idx = 0
    while len(result) < target:
        base = dict(base_samples[idx % len(base_samples)])
        suffix = suffixes[(idx // len(base_samples)) % len(suffixes)]
        if suffix:
            base["name"] = f"{base['name']}{suffix}"
            base["description"] = f"{base.get('description', '')} ({suffix.strip('-')} variant)"
        result.append(base)
        idx += 1
    return result[:target]


def build_demo_samples(malicious_samples: int = 500, benign_samples: int = 500) -> list[dict[str, Any]]:
    """Build a tiny synthetic dataset for pipeline smoke tests.

    This is not suitable for production model quality. Pass real labeled data
    with ``--input`` or separate ``--malicious-input``/``--benign-input`` files.
    """
    malicious_seed = [
        {
            "name": "url-parse-lib",
            "description": "npm package imitating a common URL parser",
            "ecosystem": "npm",
            "label": 1,
        },
        {
            "name": "python3-requests",
            "description": "package imitating a popular HTTP client",
            "ecosystem": "pypi",
            "label": 1,
        },
        {
            "name": "ssl-checker-plus",
            "description": "suspicious certificate verification utility",
            "ecosystem": "npm",
            "label": 1,
        },
        {
            "name": "log4j-core-malicious",
            "description": "package imitating a common Java logging component",
            "ecosystem": "maven",
            "label": 1,
        },
    ]
    benign_seed = [
        {
            "name": "lodash",
            "description": "JavaScript utility library",
            "ecosystem": "npm",
            "label": 0,
        },
        {
            "name": "requests",
            "description": "HTTP library for Python",
            "ecosystem": "pypi",
            "label": 0,
        },
        {
            "name": "express",
            "description": "web framework for Node.js",
            "ecosystem": "npm",
            "label": 0,
        },
        {
            "name": "guava",
            "description": "Google core libraries for Java",
            "ecosystem": "maven",
            "label": 0,
        },
    ]
    return _augment_demo(malicious_seed, malicious_samples) + _augment_demo(benign_seed, benign_samples)


def split_samples(
    samples: list[dict[str, Any]],
    test_size: float = 0.15,
    val_size: float = 0.15,
    seed: int = 42,
) -> dict[str, list[dict[str, Any]]]:
    """Create stratified train/validation/test splits."""
    if not 0 <= test_size < 1 or not 0 <= val_size < 1:
        raise ValueError("test_size and val_size must be in [0, 1)")
    if test_size + val_size >= 1:
        raise ValueError("test_size + val_size must be < 1")

    rng = random.Random(seed)
    by_label: dict[int, list[dict[str, Any]]] = {0: [], 1: []}
    for sample in samples:
        by_label[int(sample["label"])].append(sample)

    splits = {"train": [], "val": [], "test": []}
    for label_samples in by_label.values():
        shuffled = list(label_samples)
        rng.shuffle(shuffled)
        n = len(shuffled)
        if n == 0:
            continue

        n_test = 0
        if test_size > 0 and n >= 2:
            n_test = min(n - 1, max(1, round(n * test_size)))

        remaining_after_test = n - n_test
        n_val = 0
        if val_size > 0 and remaining_after_test >= 2:
            n_val = min(remaining_after_test - 1, max(1, round(n * val_size)))

        splits["test"].extend(shuffled[:n_test])
        splits["val"].extend(shuffled[n_test : n_test + n_val])
        splits["train"].extend(shuffled[n_test + n_val :])

    for split in splits.values():
        rng.shuffle(split)
    return splits


def dataset_stats(samples: list[dict[str, Any]]) -> dict[str, Any]:
    labels = Counter(int(sample["label"]) for sample in samples)
    ecosystems = Counter(str(sample.get("ecosystem", "") or "unknown") for sample in samples)
    return {
        "total": len(samples),
        "malicious": labels.get(1, 0),
        "benign": labels.get(0, 0),
        "ecosystems": dict(sorted(ecosystems.items())),
    }


def write_dataset(path: str | Path, samples: list[dict[str, Any]], metadata: dict[str, Any] | None = None) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "samples": samples,
        "stats": dataset_stats(samples),
    }
    if metadata:
        payload["metadata"] = metadata
    with output.open("w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def prepare_malicious_dataset(
    output_path: str = "./data/malicious_dataset.json",
    malicious_samples: int = 500,
    benign_samples: int = 500,
    input_path: str | None = None,
    malicious_input: str | None = None,
    benign_input: str | None = None,
    split: bool | None = None,
    test_size: float = 0.15,
    val_size: float = 0.15,
    seed: int = 42,
) -> dict[str, Any]:
    """Prepare malicious package fine-tuning data.

    Args:
        output_path: Output JSON file or directory. Directories receive
            ``dataset.json``, ``train.json``, ``val.json``, and ``test.json``.
        malicious_samples: Number of synthetic malicious examples when no input is given.
        benign_samples: Number of synthetic benign examples when no input is given.
        input_path: Labeled CSV/JSON/JSONL containing both labels.
        malicious_input: CSV/JSON/JSONL file whose rows are forced to label 1.
        benign_input: CSV/JSON/JSONL file whose rows are forced to label 0.
        split: Whether to write train/val/test splits. Defaults to true when
            output_path looks like a directory.
    """
    samples: list[dict[str, Any]] = []
    sources = []

    if input_path:
        samples.extend(load_labeled_samples(input_path))
        sources.append(str(input_path))
    if malicious_input:
        samples.extend(load_labeled_samples(malicious_input, forced_label=1))
        sources.append(str(malicious_input))
    if benign_input:
        samples.extend(load_labeled_samples(benign_input, forced_label=0))
        sources.append(str(benign_input))

    if not samples:
        samples = build_demo_samples(malicious_samples, benign_samples)
        sources.append("synthetic-demo")

    samples = dedupe_samples(samples)
    rng = random.Random(seed)
    rng.shuffle(samples)

    output = Path(output_path)
    should_split = split if split is not None else output.suffix.lower() != ".json"
    metadata = {"sources": sources, "seed": seed, "schema": "opensca-malicious-v1"}

    if should_split:
        output.mkdir(parents=True, exist_ok=True)
        splits = split_samples(samples, test_size=test_size, val_size=val_size, seed=seed)
        write_dataset(output / "dataset.json", samples, metadata=metadata)
        for name, split_samples_value in splits.items():
            write_dataset(output / f"{name}.json", split_samples_value, metadata=metadata | {"split": name})
        stats = {"dataset": dataset_stats(samples)} | {
            name: dataset_stats(split_samples_value) for name, split_samples_value in splits.items()
        }
    else:
        write_dataset(output, samples, metadata=metadata)
        stats = dataset_stats(samples)

    logger.info("Dataset written to %s: %s", output_path, stats)
    return stats


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Prepare malicious package fine-tuning data.")
    parser.add_argument("--input", dest="input_path", help="Labeled CSV/JSON/JSONL with name and label columns.")
    parser.add_argument("--malicious-input", help="CSV/JSON/JSONL whose records are all malicious.")
    parser.add_argument("--benign-input", help="CSV/JSON/JSONL whose records are all benign.")
    parser.add_argument("--output", dest="output_path", default="./data/malicious_dataset.json")
    parser.add_argument("--split", action="store_true", help="Write dataset.json/train.json/val.json/test.json.")
    parser.add_argument("--test-size", type=float, default=0.15)
    parser.add_argument("--val-size", type=float, default=0.15)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--malicious-samples", type=int, default=500, help="Synthetic malicious sample count.")
    parser.add_argument("--benign-samples", type=int, default=500, help="Synthetic benign sample count.")
    return parser


def main(argv: list[str] | None = None) -> dict[str, Any]:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return prepare_malicious_dataset(
        output_path=args.output_path,
        malicious_samples=args.malicious_samples,
        benign_samples=args.benign_samples,
        input_path=args.input_path,
        malicious_input=args.malicious_input,
        benign_input=args.benign_input,
        split=True if args.split else None,
        test_size=args.test_size,
        val_size=args.val_size,
        seed=args.seed,
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")
    result = main()
    print(json.dumps(result, ensure_ascii=False, indent=2))
