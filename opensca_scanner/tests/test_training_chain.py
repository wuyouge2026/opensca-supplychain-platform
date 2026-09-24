"""训练/评估链路的口径测试（本轮现场事故的护栏）。

现场事故回顾：CPU 环境默认 `--freeze-backbone`（只训分类头），但学习率沿用了全量微调的
2e-5，1 epoch 训完分类头 std 仍等于初始化值（0.0203 ≈ initializer_range 0.02），产物对
**训练同分布**的样本都判不出（F1=0 / 全部判为正常），而界面上只是一个「0 条」。
这里把三件必须成立的事钉住：
  1. 头训练要用头训练的学习率；
  2. 「跑完」不等于「训动」——不生效的产物必须被明确判定；
  3. 训练数据来源（合成/真实）必须落进产物元数据，否则「已启用」会被读成「有检出能力」。
"""

from __future__ import annotations

import json
from pathlib import Path

from opensca_scanner.scripts.fine_tune.train import effective_learning_rate
from opensca_scanner.service import model_admin
from opensca_scanner.service.training_tasks import _usability_limitations


class TestEffectiveLearningRate:
    def test_冻结主干时抬到一e三(self):
        assert effective_learning_rate(2e-5, True) == 1e-3
        assert effective_learning_rate(1e-4, True) == 1e-3

    def test_冻结主干但用户已给大值时不干预(self):
        assert effective_learning_rate(1e-3, True) == 1e-3
        assert effective_learning_rate(5e-3, True) == 5e-3

    def test_非冻结主干保持原值(self):
        assert effective_learning_rate(2e-5, False) == 2e-5


class TestUsabilityGate:
    def test_全部判正常_判定训练未生效(self):
        limitation = _usability_limitations(
            {"f1": 0.0, "confusion_matrix": {"tp": 0, "fp": 0, "fn": 500, "tn": 500}}
        )
        assert "训练未生效" in limitation
        assert "tp=0" in limitation

    def test_指标正常_通过门禁(self):
        assert _usability_limitations(
            {"f1": 0.94, "confusion_matrix": {"tp": 94, "fp": 3, "fn": 6, "tn": 97}}
        ) == ""

    def test_f1过低_判定未生效(self):
        limitation = _usability_limitations(
            {"f1": 0.2, "confusion_matrix": {"tp": 10, "fp": 40, "fn": 90, "tn": 60}}
        )
        assert "F1=0.200" in limitation

    def test_评估未完成_视为无法确认(self):
        assert "评估未完成" in _usability_limitations({"error": "boom"})
        assert "评估未完成" in _usability_limitations({})


class TestRecommendedThreshold:
    """判定阈值必须随产物带走：阈值是模型相关的，沿用旧默认会把“能查出来”变成“查不出来”。"""

    def test_取扫描最优点(self):
        assert model_admin.recommended_threshold({"threshold_sweep": {"best": {"threshold": 0.5}}}) == 0.5

    def test_没有扫描结果时不编一个(self):
        assert model_admin.recommended_threshold({"f1": 0.8}) is None
        assert model_admin.recommended_threshold({}) is None
        assert model_admin.recommended_threshold(None) is None

    def test_阈值类型异常时视为没有(self):
        assert model_admin.recommended_threshold({"threshold_sweep": {"best": {"threshold": "0.5"}}}) is None


class TestDatasetKind:
    def _write_dataset(self, tmp_path: Path, samples: list[dict], monkeypatch) -> None:
        directory = tmp_path / "ds_test"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "dataset.json").write_text(
            json.dumps({"samples": samples}, ensure_ascii=False), encoding="utf-8"
        )
        monkeypatch.setattr(model_admin, "datasets_dir", lambda: tmp_path)

    def test_模板数据集_标为合成(self, tmp_path, monkeypatch):
        samples = [
            {"name": f"evil-pkg-{i}", "label": 1, "description": "postinstall hook 外联未知域名"}
            for i in range(10)
        ] + [
            {"name": f"good-pkg-{i}", "label": 0, "description": "widely used utility library"}
            for i in range(10)
        ]
        self._write_dataset(tmp_path, samples, monkeypatch)

        assert model_admin.dataset_kind("ds_test") == "synthetic"

    def test_真实形态数据集_标为真实(self, tmp_path, monkeypatch):
        samples = [
            {"name": f"pkg-{i}", "label": i % 2, "description": f"description number {i}"}
            for i in range(30)
        ]
        self._write_dataset(tmp_path, samples, monkeypatch)

        assert model_admin.dataset_kind("ds_test") == "real"

    def test_拿不准时报未知_不误标(self, tmp_path, monkeypatch):
        samples = [{"name": "a", "label": 1, "description": "x"}] * 5
        self._write_dataset(tmp_path, samples, monkeypatch)

        assert model_admin.dataset_kind("ds_test") == "unknown"

    def test_数据集不存在时未知(self, tmp_path, monkeypatch):
        monkeypatch.setattr(model_admin, "datasets_dir", lambda: tmp_path)

        assert model_admin.dataset_kind("ds_missing") == "unknown"
        assert model_admin.dataset_kind("") == "unknown"
