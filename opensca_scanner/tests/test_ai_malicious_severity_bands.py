"""AI 命中严重度必须随置信度分档，不能"过线即 medium"。

背景（任务 90 复核 + R-14 阈值评估）：
- 运行时阈值 0.5 是评估报告推荐值（F1 0.845 / 召回 0.756，误报 3/190≈1.6%），
  下调到 0.8 会把召回砍到 0.411——所以**不该靠提阈值消噪**；
- 但严重度只在高位分档（>0.9 high、>0.95 critical），0.51 与 0.89 一律 medium，
  于是 0.52 的"擦边线索"和 0.89 的"高度可疑"在界面上等价，用户无法据此排优先级。

因此按置信度分四档，阈值不动（不丢检出），只让严重度如实反映把握程度。
"""

from __future__ import annotations

from opensca_scanner.core.models import Component
from opensca_scanner.core.rules.ai_malicious import AIMaliciousRule


class _FakeDetector:
    """替身：直接给定 malicious_prob，绕开真实模型推理。"""

    def __init__(self, prob: float):
        self._prob = prob

    def is_model_ready(self) -> bool:
        return True

    def predict(self, package_name: str, description: str = "", vendor: str = "", ecosystem: str = "") -> dict:
        return {
            'malicious_prob': self._prob,
            'benign_prob': 1.0 - self._prob,
            'is_malicious': True,
            'error': None,
        }


def _rule(prob: float, threshold: float = 0.5) -> AIMaliciousRule:
    rule = AIMaliciousRule(model_path='/nonexistent', threshold=threshold)
    rule._detector = _FakeDetector(prob)  # 直接注入，跳过懒加载
    return rule


def _sev(prob: float) -> str:
    findings = _rule(prob).analyze(Component(name='demo-pkg', version='1.0.0'), {})
    assert len(findings) == 1
    return findings[0].severity


class TestSeverityBands:
    def test_low_band_is_not_medium(self) -> None:
        """0.5~0.75 的擦边命中应为 low（辅助线索），不再是 medium。"""
        assert _sev(0.514) == 'low'
        assert _sev(0.57) == 'low'
        assert _sev(0.646) == 'low'
        assert _sev(0.749) == 'low'

    def test_medium_band(self) -> None:
        """0.75~0.9 是"较可疑"，保持 medium。"""
        assert _sev(0.75) == 'medium'
        assert _sev(0.82) == 'medium'
        assert _sev(0.9) == 'medium'

    def test_high_and_critical_unchanged(self) -> None:
        assert _sev(0.91) == 'high'
        assert _sev(0.95) == 'high'
        assert _sev(0.96) == 'critical'
        assert _sev(0.999) == 'critical'

    def test_probability_still_reported(self) -> None:
        """分档不改变证据字段：概率仍要落在 extra_data 供人工复核。"""
        findings = _rule(0.57).analyze(Component(name='x', version='1'), {})
        assert abs(findings[0].extra_data['ai_malicious_prob'] - 0.57) < 1e-9
        assert findings[0].extra_data['source'] == 'ai_malicious'

    def test_recommendation_matches_confidence(self) -> None:
        """低置信度的措辞不能说"立即替换"。"""
        low = _rule(0.57).analyze(Component(name='x', version='1'), {})[0]
        assert '立即' not in low.recommendation

        high = _rule(0.97).analyze(Component(name='x', version='1'), {})[0]
        assert '立即' in high.recommendation
