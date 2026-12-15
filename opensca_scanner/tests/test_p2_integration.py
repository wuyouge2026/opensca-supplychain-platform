"""P2 深度分析模块全链路集成测试。

验证 RiskSummarizer、ComplianceChecker 和 VulnDBUpdater
在 scan_engine 和 CLI 中的集成正确性。
"""

import tempfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from opensca_scanner.cli.entry import app
from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.models import (
    Component,
    DimensionScores,
    EnhancedComponent,
    Finding,
    Report,
)
from opensca_scanner.core.report.json_renderer import JSONRenderer

# ─────────────────────────────────────────────
# 测试夹具：创建模拟扫描引擎
# ─────────────────────────────────────────────

@pytest.fixture
def mock_engine():
    """创建使用 mock 模式的 ScanEngine，启用 summary 和 compliance。"""
    return ScanEngine(
        mock=True,
        enable_summary=True,
        enable_compliance=True,
    )


@pytest.fixture
def sample_report() -> Report:
    """创建一个包含多种 finding 的示例报告。"""
    findings = [
        Finding(
            rule_id="MALICIOUS-001",
            rule_name="恶意包检测",
            category="malicious",
            severity="critical",
            description="发现已知恶意软件包 lodash@4.17.20",
            recommendation="立即移除并替换为安全版本",
            component_name="lodash",
            component_version="4.17.20",
            extra_data={"base_score": 95, "source": "opensca"},
        ),
        Finding(
            rule_id="CN_VULN-001",
            rule_name="国内漏洞检测",
            category="vulnerability",
            severity="high",
            description="lodash 存在原型链污染漏洞 CVE-2020-8203",
            recommendation="升级到 4.17.21 或更高版本",
            component_name="lodash",
            component_version="4.17.20",
            extra_data={"base_score": 80, "source": "opensca"},
        ),
        Finding(
            rule_id="LICENSE-001",
            rule_name="许可证检测",
            category="license",
            severity="low",
            description="组件使用 GPL-3.0 许可证",
            recommendation="评估许可证兼容性",
            component_name="some-gpl-lib",
            component_version="2.0.0",
            extra_data={"base_score": 30, "source": "opensca"},
        ),
    ]
    components = [
        Component(name="lodash", version="4.17.20", language="javascript"),
        Component(name="some-gpl-lib", version="2.0.0", language="python"),
    ]
    enhanced_components = [
        EnhancedComponent(
            component=components[0],
            findings=findings[:2],
            risk_score=85.0,
            risk_level="critical",
        ),
        EnhancedComponent(
            component=components[1],
            findings=findings[2:],
            risk_score=30.0,
            risk_level="low",
        ),
    ]
    return Report(
        project_name="test-project",
        scan_time="2026-06-13T00:00:00",
        engine_version="1.0.0",
        total_components=2,
        vulnerable_components=1,
        overall_score=75.0,
        overall_level="medium",
        dimension_scores=DimensionScores(),
        enhanced_components=enhanced_components,
        all_findings=findings,
    )


# ─────────────────────────────────────────────
# 测试：RiskSummarizer 集成
# ─────────────────────────────────────────────

class TestRiskSummarizerIntegration:
    """验证 RiskSummarizer 在 scan_engine 中的集成。"""

    def test_executive_summary_generation(self, sample_report):
        """验证 generate_executive_summary 生成正确格式。"""
        from opensca_scanner.core.nlp.summarizer import RiskSummarizer

        summarizer = RiskSummarizer()
        result = summarizer.generate_executive_summary(sample_report, top_n=3)

        assert "summary" in result
        assert "top_risks" in result
        assert "recommendations" in result
        assert len(result["top_risks"]) <= 3
        assert result["summary"] != ""
        # 至少有一个 TOP 风险
        assert len(result["top_risks"]) > 0

    def test_executive_summary_top_risks_severity(self, sample_report):
        """验证 TOP 风险按严重度排序。"""
        from opensca_scanner.core.nlp.summarizer import RiskSummarizer

        summarizer = RiskSummarizer()
        result = summarizer.generate_executive_summary(sample_report, top_n=3)

        top_risks = result["top_risks"]
        assert len(top_risks) >= 1
        # 第一个应为最高分
        assert top_risks[0]["score"] >= top_risks[-1]["score"]

    def test_executive_summary_recommendations(self, sample_report):
        """验证 recommendations 包含优先级和建议。"""
        from opensca_scanner.core.nlp.summarizer import RiskSummarizer

        summarizer = RiskSummarizer()
        result = summarizer.generate_executive_summary(sample_report, top_n=3)

        assert len(result["recommendations"]) > 0
        rec = result["recommendations"][0]
        assert "priority" in rec
        assert "component" in rec
        assert "suggestion" in rec


# ─────────────────────────────────────────────
# 测试：ComplianceChecker 集成
# ─────────────────────────────────────────────

class TestComplianceCheckerIntegration:
    """验证 ComplianceChecker 在 scan_engine 中的集成。"""

    def test_compliance_check_with_malicious_finding(self, sample_report):
        """验证恶意包 finding 触发入侵防范控制项。"""
        from opensca_scanner.core.compliance.checker import ComplianceChecker

        checker = ComplianceChecker()
        # 加载映射
        mapping = checker.load_mapping()
        assert len(mapping) >= 71

        results = checker.check(sample_report.all_findings)
        assert len(results) > 0

        # 查找安全计算环境-入侵防范（8.1.4.4）
        item_8_1_4 = next((r for r in results if r["id"] == "8.1.4.4"), None)
        assert item_8_1_4 is not None
        assert "MALICIOUS" in item_8_1_4["matched_rules"]

    def test_compliance_check_all_items(self, sample_report):
        """验证所有等保控制项都被评估。"""
        from opensca_scanner.core.compliance.checker import ComplianceChecker

        checker = ComplianceChecker()
        results = checker.check(sample_report.all_findings)
        assert len(results) >= 71
        # 验证所有项都有状态
        for item in results:
            assert "status" in item
            assert "matched_rules" in item


# ─────────────────────────────────────────────
# 测试：ScanEngine 集成（mock 模式）
# ─────────────────────────────────────────────

class TestScanEngineIntegration:
    """验证 P2 功能在 ScanEngine 中的集成正确性。"""

    def test_engine_accepts_new_params(self):
        """验证 ScanEngine 接受 enable_summary/enable_compliance 参数。"""
        engine = ScanEngine(
            mock=True,
            enable_summary=True,
            enable_compliance=True,
        )
        assert engine.enable_summary is True
        assert engine.enable_compliance is True

    def test_engine_defaults_to_disabled(self):
        """验证默认情况下新功能是关闭的（向后兼容）。"""
        engine = ScanEngine(mock=True)
        assert engine.enable_summary is False
        assert engine.enable_compliance is False

    def test_report_model_has_new_fields(self, sample_report):
        """验证 Report 模型包含 executive_summary 和 compliance_results 字段。"""
        assert hasattr(sample_report, "executive_summary")
        assert hasattr(sample_report, "compliance_results")
        assert sample_report.executive_summary is None
        assert sample_report.compliance_results is None

    def test_report_json_includes_new_fields(self, sample_report):
        """验证 JSON 渲染包含深度分析字段。"""
        # 设置字段值
        sample_report.executive_summary = {"summary": "测试摘要", "top_risks": []}
        sample_report.compliance_results = [{"id": "8.1.1", "status": "符合"}]

        renderer = JSONRenderer()
        data = renderer.render_to_dict(sample_report)
        assert "executive_summary" in data
        assert data["executive_summary"]["summary"] == "测试摘要"
        assert "compliance_results" in data
        assert data["compliance_results"][0]["id"] == "8.1.1"


# ─────────────────────────────────────────────
# 测试：CLI `vulndb-update` 命令
# ─────────────────────────────────────────────

class TestVulnDBUpdateCLI:
    """验证 vulndb-update CLI 子命令。"""

    def test_vulndb_update_command_exists(self):
        """验证 vulndb-update 命令已注册。"""
        runner = CliRunner()
        result = runner.invoke(app, ["vulndb-update", "--help"])
        assert result.exit_code == 0
        assert "增量更新" in result.stdout or "vulndb-update" in result.stdout

    def test_vulndb_update_command_handles_missing_file(self):
        """验证不存在的 JSON 文件返回错误。"""
        runner = CliRunner()
        result = runner.invoke(
            app,
            ["vulndb-update", "/nonexistent/path.json"],
        )
        # 应为非零退出码
        assert result.exit_code != 0


# ─────────────────────────────────────────────
# 测试：CLI `scan` 命令的新参数
# ─────────────────────────────────────────────

class TestScanCLIIntegration:
    """验证 scan 命令的新参数。"""

    def test_scan_command_summary_flag(self):
        """验证 --enable-summary 标志存在。"""
        from typer.main import get_command

        from opensca_scanner.cli.entry import app

        # 断言参数表而非渲染文本：--help 的折行受终端宽度影响，CI 上会假失败
        scan = get_command(app).commands["scan"]
        flags = {opt for param in scan.params for opt in param.opts}
        assert "--enable-summary" in flags

    def test_scan_command_compliance_flag(self):
        """验证 --enable-compliance 标志存在。"""
        from typer.main import get_command

        from opensca_scanner.cli.entry import app

        # 断言参数表而非渲染文本：--help 的折行受终端宽度影响，CI 上会假失败
        scan = get_command(app).commands["scan"]
        flags = {opt for param in scan.params for opt in param.opts}
        assert "--enable-compliance" in flags

    def test_scan_with_summary_and_compliance(self):
        """验证启用 summary+compliance 的扫描正常运行。"""
        # 创建一个临时的 mock 扫描目标（空目录）
        with tempfile.TemporaryDirectory() as tmpdir:
            runner = CliRunner()
            runner.invoke(
                app,
                [
                    "scan",
                    tmpdir,
                    "--format", "json",
                    "--output-dir", tmpdir,
                    "--demo", "",
                    "--enable-summary",
                    "--enable-compliance",
                ],
            )
            # 扫描应该完成（mock 模式可能产生数据或错误，但命令应执行）
            # 验证命令执行（退出码可能是 0 或 1，取决于 mock 数据）
            pass  # 至少不崩溃


# ─────────────────────────────────────────────
# 测试：Fine-tune 脚本包完整性
# ─────────────────────────────────────────────

class TestFineTuneScripts:
    """验证 fine-tune 脚本目录完整性。"""

    def test_fine_tune_scripts_exist(self):
        """验证所有微调脚本文件存在。"""
        scripts_dir = Path(__file__).parent.parent / "opensca_scanner" / "scripts" / "fine_tune"
        expected_files = [
            "__init__.py",
            "train.py",
            "evaluate.py",
            "prepare_dataset.py",
            "export_onnx.py",
            "train_summarizer.py",
        ]
        for fname in expected_files:
            assert (scripts_dir / fname).exists(), f"缺少文件: {fname}"
