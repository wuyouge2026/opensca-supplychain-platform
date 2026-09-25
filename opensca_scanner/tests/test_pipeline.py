"""Pipeline 管线编排器单元测试。"""


from opensca_scanner.cli.parser import OpenSCAResultParser as OpenSCAParser
from opensca_scanner.core.pipeline import Pipeline
from opensca_scanner.core.rules.base import BaseRule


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


class TestDataReadiness:
    """规则数据文件就绪诊断（C6）。

    文件缺失时规则只会静默 0 产出（`_load_json_db` 打 warning 后返回空表），
    对外与"扫了但没风险"完全一致——所以必须能把"哪张表没到位"显式讲出来。
    """

    def test_describe_data_files_marks_present_and_missing(self, tmp_path):
        from opensca_scanner.core.pipeline import describe_data_files

        present = tmp_path / "ok.json"
        present.write_text("[]", encoding="utf-8")

        readiness = describe_data_files(
            {"ok": str(present), "gone": str(tmp_path / "gone.json"), "unset": ""}
        )

        assert readiness["ok"]["present"] is True
        assert readiness["ok"]["sizeBytes"] == 2
        assert readiness["ok"]["mtime"]
        assert readiness["gone"]["present"] is False
        assert readiness["gone"]["sizeBytes"] == 0
        assert readiness["gone"]["mtime"] == ""
        assert readiness["unset"]["present"] is False

    def test_default_pipeline_exposes_readiness(self, tmp_path, monkeypatch):
        (tmp_path / "license_db.json").write_text("[]", encoding="utf-8")
        monkeypatch.setenv("OPENSCA_RULES_DIR", str(tmp_path))

        from opensca_scanner.core.pipeline import create_default_pipeline

        readiness = create_default_pipeline(enable_lifecycle_check=True).data_readiness

        assert readiness["license_db"]["present"] is True
        assert readiness["license_db"]["sizeBytes"] == 2
        assert readiness["cn_vuln_db"]["present"] is False
        # 启用生命周期后，EOL 表也纳入诊断（它是可随 libpack 更新的外部文件）
        assert readiness["eol_db"]["present"] is False

    def test_eol_not_tracked_when_lifecycle_disabled(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OPENSCA_RULES_DIR", str(tmp_path))

        from opensca_scanner.core.pipeline import create_default_pipeline

        assert "eol_db" not in create_default_pipeline(enable_lifecycle_check=False).data_readiness
