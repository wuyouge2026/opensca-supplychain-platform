"""Pipeline 管线编排器单元测试。"""

import pytest

from opensca_scanner.core.models import Component
from opensca_scanner.core.pipeline import Pipeline
from opensca_scanner.core.rules.base import BaseRule
from opensca_scanner.cli.parser import OpenSCAResultParser as OpenSCAParser


class TestPipelineInit:
    """Pipeline 初始化测试。"""

    def test_init_rules_empty(self):
        """测试 Pipeline 初始化后规则列表为空。"""
        pipeline = Pipeline()
        assert pipeline.rules == []


class TestPipelineRegisterRule:
    """Pipeline 注册规则测试。"""

    def test_register_rule_sorts_by_priority(self, cn_vuln_rule):
        """测试注册规则后按 priority 升序排序（数值越小优先级越高）。"""
        pipeline = Pipeline()

        # 注册一个自定义的高优先级规则（priority=5）
        class HighPriorityRule(BaseRule):
            rule_id = "HIGH_001"
            rule_name = "高优先级规则"
            category = "test"
            priority = 5

            def analyze(self, component, context):
                return []

        # cn_vuln_rule 的 priority = 10
        high_rule = HighPriorityRule()
        pipeline.register_rule(high_rule)
        pipeline.register_rule(cn_vuln_rule)

        assert len(pipeline.rules) == 2
        assert pipeline.rules[0].priority == 5
        assert pipeline.rules[1].priority == 10
        assert pipeline.rules[0].rule_id == "HIGH_001"
        assert pipeline.rules[1].rule_id == "CN_VULN_001"


class TestPipelineRun:
    """Pipeline 运行测试。"""

    def test_run_with_cn_vuln_rule_returns_findings(
        self, sample_opensca_json, pipeline_with_cn_vuln
    ):
        """测试使用含 CNVulnRule 的 Pipeline 运行，验证返回 EnhancedComponent 和 Finding。"""
        parser = OpenSCAParser()
        opensca_result = parser.parse(sample_opensca_json)

        enhanced_components, all_findings = pipeline_with_cn_vuln.run(opensca_result)

        # 应有 3 个组件：log4j-core, jackson-databind, guava（去重后）
        assert len(enhanced_components) == 3

        # log4j-core 2.14.1 应匹配到漏洞
        log4j_enhanced = [
            ec
            for ec in enhanced_components
            if ec.component.name == "log4j-core"
        ]
        assert len(log4j_enhanced) == 1
        assert len(log4j_enhanced[0].matched_vulnerabilities) > 0
        assert len(log4j_enhanced[0].findings) > 0

        # verifying finding category
        for finding in all_findings:
            assert finding.rule_id == "CN_VULN_001"

        # all_findings 不应为空
        assert len(all_findings) > 0

    def test_run_with_cn_vuln_rule_risk_scores(
        self, sample_opensca_json, pipeline_with_cn_vuln
    ):
        """测试 Pipeline 运行后风险评分和等级正确。"""
        parser = OpenSCAParser()
        opensca_result = parser.parse(sample_opensca_json)

        enhanced_components, _ = pipeline_with_cn_vuln.run(opensca_result)

        # log4j-core 有漏洞，风险分应 > 0
        log4j_enhanced = [
            ec
            for ec in enhanced_components
            if ec.component.name == "log4j-core"
        ]
        assert log4j_enhanced[0].risk_score > 0
        assert log4j_enhanced[0].risk_level != "unknown"

        # jackson-databind 无漏洞，风险分应为 0
        jackson_enhanced = [
            ec
            for ec in enhanced_components
            if ec.component.name == "jackson-databind"
        ]
        assert jackson_enhanced[0].risk_score == 0
        assert jackson_enhanced[0].risk_level == "none"

    def test_run_empty_rules(self, sample_opensca_json):
        """测试空规则列表的 Pipeline 运行不报错。"""
        pipeline = Pipeline()
        parser = OpenSCAParser()
        opensca_result = parser.parse(sample_opensca_json)

        # 空规则列表不应抛出异常
        enhanced_components, all_findings = pipeline.run(opensca_result)

        assert len(enhanced_components) == 3
        assert len(all_findings) == 0

        # log4j-core 有 2 个 OpenSCA 自带漏洞
        log4j_ec = [ec for ec in enhanced_components if ec.component.name == "log4j-core"][0]
        assert len(log4j_ec.matched_vulnerabilities) == 2
        assert len(log4j_ec.findings) == 0
        assert log4j_ec.risk_score == 0
        assert log4j_ec.risk_level == "none"

        # jackson-databind 和 guava 不应有漏洞
        for ec in enhanced_components:
            if ec.component.name != "log4j-core":
                assert len(ec.matched_vulnerabilities) == 0
                assert ec.risk_score == 0
                assert ec.risk_level == "none"
