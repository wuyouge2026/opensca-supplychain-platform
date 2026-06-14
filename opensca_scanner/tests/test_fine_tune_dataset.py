"""Tests for malicious package fine-tuning dataset utilities."""

from __future__ import annotations

import json

from opensca_scanner.scripts.fine_tune.prepare_dataset import (
    load_labeled_samples,
    parse_label,
    prepare_malicious_dataset,
    sample_to_text,
    split_samples,
)


def test_parse_label_accepts_common_values():
    assert parse_label("malicious") == 1
    assert parse_label("benign") == 0
    assert parse_label(True) == 1
    assert parse_label(0) == 0


def test_load_labeled_samples_from_csv(tmp_path):
    dataset = tmp_path / "samples.csv"
    dataset.write_text(
        "package_name,summary,ecosystem,label\n"
        "event-stream,known malicious npm package,npm,malicious\n"
        "requests,HTTP client,pypi,benign\n",
        encoding="utf-8",
    )

    samples = load_labeled_samples(dataset)

    assert [sample["name"] for sample in samples] == ["event-stream", "requests"]
    assert [sample["label"] for sample in samples] == [1, 0]
    assert samples[0]["description"] == "known malicious npm package"


def test_load_labeled_samples_from_jsonl_with_forced_label(tmp_path):
    dataset = tmp_path / "malicious.jsonl"
    dataset.write_text(
        json.dumps({"name": "fake-lodash", "description": "typosquat", "ecosystem": "npm"})
        + "\n",
        encoding="utf-8",
    )

    samples = load_labeled_samples(dataset, forced_label=1)

    assert samples == [
        {
            "name": "fake-lodash",
            "description": "typosquat",
            "ecosystem": "npm",
            "label": 1,
        }
    ]


def test_prepare_dataset_writes_stratified_splits(tmp_path):
    input_path = tmp_path / "labeled.json"
    records = [
        {"name": f"bad-{idx}", "description": "malicious", "ecosystem": "npm", "label": 1}
        for idx in range(10)
    ] + [
        {"name": f"good-{idx}", "description": "benign", "ecosystem": "npm", "label": 0}
        for idx in range(10)
    ]
    input_path.write_text(json.dumps({"samples": records}), encoding="utf-8")
    output_dir = tmp_path / "processed"

    stats = prepare_malicious_dataset(
        input_path=str(input_path),
        output_path=str(output_dir),
        split=True,
        test_size=0.2,
        val_size=0.2,
        seed=7,
    )

    assert stats["dataset"]["total"] == 20
    for name in ("dataset.json", "train.json", "val.json", "test.json"):
        assert (output_dir / name).exists()
    train = json.loads((output_dir / "train.json").read_text(encoding="utf-8"))["samples"]
    assert {sample["label"] for sample in train} == {0, 1}


def test_split_samples_keeps_both_labels_in_each_split_when_possible():
    samples = [
        {"name": f"bad-{idx}", "description": "", "ecosystem": "npm", "label": 1}
        for idx in range(8)
    ] + [
        {"name": f"good-{idx}", "description": "", "ecosystem": "npm", "label": 0}
        for idx in range(8)
    ]

    splits = split_samples(samples, test_size=0.25, val_size=0.25, seed=3)

    assert {sample["label"] for sample in splits["train"]} == {0, 1}
    assert {sample["label"] for sample in splits["val"]} == {0, 1}
    assert {sample["label"] for sample in splits["test"]} == {0, 1}


def test_sample_to_text_matches_runtime_format():
    text = sample_to_text(
        {
            "name": "event-stream",
            "description": "known attack",
            "vendor": "npm",
            "ecosystem": "javascript",
            "label": 1,
        }
    )

    assert "Package: event-stream" in text
    assert "Description: known attack" in text
    assert "Vendor: npm" in text
    assert "Ecosystem: javascript" in text
