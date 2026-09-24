"""AI 恶意包检测的「状态可见性」测试。

为什么要它：AI 检测在三种完全不同的情况下都会「一个都不报」——① 未启用；
② 依赖/模型缺失（推理每次抛异常被吞掉）；③ 模型在但**没有判别力**（logits 幅度小于阈值，
现场实测某产物为 0.37，概率约 0.5）。三者在界面上原本都只是「0 条」，
用户会把「没查」读成「没问题」。这里锁定：三种情况都必须被识别，并带出可读原因与证据。
"""

from __future__ import annotations

from typing import Any

import pytest

from opensca_scanner.core.models import Component
from opensca_scanner.core.nlp import health
from opensca_scanner.core.rules import ai_malicious


class _FakeDetector:
    """可编程的检测器替身：不加载任何真实模型。"""

    def __init__(self, results: list[dict[str, Any]]):
        self._results = list(results)
        self._index = 0

    def is_model_ready(self) -> bool:
        return True

    def predict(
        self,
        package_name: str = "",
        description: str = "",
        vendor: str = "",
        ecosystem: str = "",
    ) -> dict[str, Any]:
        result = self._results[min(self._index, len(self._results) - 1)]
        self._index += 1
        return dict(result)


def _fine_tuned(prob: float, benign: bool = False) -> dict[str, Any]:
    return {
        "malicious_prob": prob,
        "benign_prob": 1 - prob,
        "is_malicious": (not benign) and prob > 0.8,
        "is_fine_tuned": True,
        "error": None,
    }


def _untrained() -> dict[str, Any]:
    # 现场实测的无效产物数值：logits 幅度 0.37、概率约 0.5（等于抛硬币）
    return {
        "malicious_prob": 0.4971,
        "benign_prob": 0.5029,
        "is_malicious": False,
        "is_fine_tuned": False,
        "error": None,
    }


class TestProbeDetector:
    def test_有判别力的模型_探针标记可用(self):
        probe = health.probe_detector(
            _FakeDetector([_fine_tuned(0.97), _fine_tuned(0.03, benign=True)])
        )
        assert probe["available"] is True
        assert probe["reason"] is None
        assert probe["separated"] is True

    def test_无判别力的模型_探针给出可读原因(self):
        probe = health.probe_detector(_FakeDetector([_untrained()]))
        assert probe["available"] is False
        assert "无判别力" in probe["reason"]
        assert probe["malicious_prob"] == pytest.approx(0.4971, abs=1e-4)

    def test_推理报错_探针说明是不可用而不是没问题(self):
        probe = health.probe_detector(
            _FakeDetector([{"error": "No module named 'onnxruntime'"}])
        )
        assert probe["available"] is False
        assert "推理不可用" in probe["reason"]
        assert "onnxruntime" in probe["reason"]


class TestRuleStatusInContext:
    def _rule(self, monkeypatch, results):
        monkeypatch.setattr(
            ai_malicious, "MaliciousDetector", lambda **kwargs: _FakeDetector(results)
        )
        return ai_malicious.AIMaliciousRule(model_path="/models/fake", threshold=0.8)

    def test_已启用且命中_状态带命中数与样本(self, monkeypatch):
        rule = self._rule(
            monkeypatch,
            [_fine_tuned(0.97), _fine_tuned(0.03, benign=True), _fine_tuned(0.95)],
        )
        context: dict[str, Any] = {}

        findings = rule.analyze(Component(name="evil-pkg", version="1.0.0"), context)

        entry = context["detector_status"]["AI_MALICIOUS"]
        assert entry["state"] == "ready"
        assert entry["hits"] == 1
        assert entry["samples"][0]["name"] == "evil-pkg"
        assert len(findings) == 1

    def test_未微调产物_状态为不可用并写明原因(self, monkeypatch):
        rule = self._rule(monkeypatch, [_untrained()])
        context: dict[str, Any] = {}

        findings = rule.analyze(Component(name="lodash", version="4.17.20"), context)

        entry = context["detector_status"]["AI_MALICIOUS"]
        assert findings == []
        assert entry["state"] == "unavailable"
        assert "无判别力" in entry["reason"]

    def test_同一轮扫描只探一次(self, monkeypatch):
        rule = self._rule(monkeypatch, [_fine_tuned(0.1, benign=True)] * 4)
        context: dict[str, Any] = {}

        rule.analyze(Component(name="a", version="1.0.0"), context)
        rule.analyze(Component(name="b", version="1.0.0"), context)

        entry = context["detector_status"]["AI_MALICIOUS"]
        assert entry["hits"] == 0
        assert "probe" in entry


class TestPipelineStatusPlumbing:
    def test_引擎能从上下文取到检测器状态(self):
        from opensca_scanner.core.pipeline import Pipeline

        pipeline = Pipeline()
        pipeline.last_context = {"detector_status": {"AI_MALICIOUS": {"state": "not_enabled"}}}

        assert pipeline.detector_status() == {"AI_MALICIOUS": {"state": "not_enabled"}}

    def test_没有状态时返回空字典(self):
        from opensca_scanner.core.pipeline import Pipeline

        assert Pipeline().detector_status() == {}
