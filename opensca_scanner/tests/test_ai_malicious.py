"""AI 恶意包检测测试。"""

from pathlib import Path

import pytest

from opensca_scanner.core.models import Component
from opensca_scanner.core.nlp.detector import MaliciousDetector
from opensca_scanner.core.nlp.version_extractor import VersionRangeExtractor
from opensca_scanner.core.rules.ai_malicious import AIMaliciousRule


class TestMaliciousDetector:
    """测试 MaliciousDetector（模拟模式）。"""

    def test_detector_init_valid_path(self):
        """使用有效模型路径初始化（需 torch 与本地模型目录，否则跳过）。"""
        pytest.importorskip("torch")
        model_dir = Path(__file__).resolve().parents[3] / "chinese-roberta-wwm-ext"
        if not model_dir.is_dir():
            pytest.skip("本地未提供 chinese-roberta-wwm-ext 模型目录")
        detector = MaliciousDetector(
            model_path=str(model_dir)
        )
        assert detector.is_model_ready()
        assert detector.threshold == 0.8

    def test_detector_init_invalid_path(self):
        """使用无效路径初始化。"""
        detector = MaliciousDetector(model_path="/nonexistent/path")
        assert not detector.is_model_ready()

    def test_predict_returns_dict(self):
        """predict 返回包含所需字段的字典。"""
        detector = MaliciousDetector(
            model_path="D:/Thinkpad/Desktop/新的/供应链/chinese-roberta-wwm-ext",
            threshold=0.8,
        )
        result = detector.predict(
            package_name="test-package",
            description="A test package",
        )
        assert "malicious_prob" in result
        assert "benign_prob" in result
        assert "is_malicious" in result
        assert "error" in result
        assert 0.0 <= result["malicious_prob"] <= 1.0

    def test_predict_invalid_package_name(self):
        """空包名不应导致崩溃（需 torch 与本地模型目录，否则跳过）。"""
        pytest.importorskip("torch")
        model_dir = Path(__file__).resolve().parents[3] / "chinese-roberta-wwm-ext"
        if not model_dir.is_dir():
            pytest.skip("本地未提供 chinese-roberta-wwm-ext 模型目录")
        detector = MaliciousDetector(
            model_path=str(model_dir)
        )
        result = detector.predict(package_name="", description="")
        assert result["error"] is None or result["error"] == ""


class TestAIMaliciousRule:
    """测试 AIMaliciousRule。"""

    def test_rule_init(self):
        """规则初始化。"""
        rule = AIMaliciousRule(
            model_path="D:/Thinkpad/Desktop/新的/供应链/chinese-roberta-wwm-ext"
        )
        assert rule.rule_id == "AI_MALICIOUS"
        assert rule.priority == 25

    def test_rule_analyze_returns_list(self):
        """analyze 返回列表。"""
        rule = AIMaliciousRule(
            model_path="D:/Thinkpad/Desktop/新的/供应链/chinese-roberta-wwm-ext"
        )
        comp = Component(name="test-pkg", version="1.0.0")
        findings = rule.analyze(comp, {})
        assert isinstance(findings, list)
        # 模型未 fine-tune，不应该产生 finding
        assert len(findings) == 0

    def test_rule_analyze_invalid_model(self):
        """无效模型路径不应崩溃。"""
        rule = AIMaliciousRule(
            model_path="/nonexistent/path"
        )
        comp = Component(name="test-pkg", version="1.0.0")
        findings = rule.analyze(comp, {})
        assert isinstance(findings, list)
        assert len(findings) == 0


class TestVersionRangeExtractor:
    """测试 VersionRangeExtractor。"""

    def setup_method(self):
        self.extractor = VersionRangeExtractor()

    def test_version_before_pattern(self):
        """"before X" 模式。"""
        result = self.extractor.extract(
            "lodash before 4.17.21"
        )
        assert len(result["affected_ranges"]) > 0
        assert result["confidence"] in ("high", "medium")

    def test_version_through_pattern(self):
        """"X through Y" 模式。"""
        result = self.extractor.extract(
            "versions 1.0.0 through 1.5.0"
        )
        assert len(result["affected_ranges"]) > 0

    def test_fixed_version_pattern(self):
        """"fixed in X" 模式。"""
        result = self.extractor.extract(
            "A vulnerability was found. Fixed in version 1.2.3"
        )
        assert "1.2.3" in result["fixed_versions"]

    def test_empty_description(self):
        """空描述应返回低置信度。"""
        result = self.extractor.extract("")
        assert result["confidence"] == "low"

    def test_no_version_info(self):
        """无版本信息的描述。"""
        result = self.extractor.extract(
            "This is a general description without version info"
        )
        assert result["confidence"] == "low"

    def test_chinese_pattern(self):
        """中文描述模式。"""
        result = self.extractor.extract(
            "影响版本 1.0.0 至 2.0.0"
        )
        assert len(result["affected_ranges"]) > 0

    def test_is_version_affected(self):
        """版本是否在区间内。"""
        # 在区间内
        assert self.extractor.is_version_affected(
            "1.5.0",
            [{"start": "1.0.0", "end": "2.0.0"}],
        )
        # 不在区间内
        assert not self.extractor.is_version_affected(
            "3.0.0",
            [{"start": "1.0.0", "end": "2.0.0"}],
        )

    def test_prior_to_pattern(self):
        """"prior to X" 模式。"""
        result = self.extractor.extract(
            "Apache Log4j2 prior to 2.15.0"
        )
        assert len(result["affected_ranges"]) > 0
