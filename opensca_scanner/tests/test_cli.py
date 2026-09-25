"""CLI、Parser 和 ScanEngine 单元测试。"""

from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import pytest

from opensca_scanner.cli.entry import app
from opensca_scanner.cli.parser import OpenSCAResultParser
from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.models import DimensionScores, OpenSCAResult


class TestOpenSCAResultParser:
    """测试 OpenSCAResultParser 解析器。"""

    @pytest.fixture
    def parser(self) -> OpenSCAResultParser:
        return OpenSCAResultParser()

    def test_parse_empty(self, parser: OpenSCAResultParser):
        """空输出解析。"""
        result = parser.parse({"info": {}, "depends": []})
        assert isinstance(result, OpenSCAResult)
        assert result.tool_name == ""
        assert result.components == []
        assert result.vulnerabilities == []

    def test_parse_full(
        self, parser: OpenSCAResultParser, sample_opensca_json: dict
    ):
        """完整输出解析，包含组件和漏洞。"""
        result = parser.parse(sample_opensca_json)

        assert result.tool_name == "opensca-cli"
        assert result.tool_version == "v3.0.11"
        assert result.scan_time is not None

        # 组件（去重后应为 3 个：log4j-core、jackson-databind、guava）
        assert len(result.components) == 3

        # 验证组件
        names = {c.name for c in result.components}
        assert names == {"log4j-core", "jackson-databind", "guava"}

        # 验证 log4j-core
        log4j = [c for c in result.components if c.name == "log4j-core"][0]
        assert log4j.vendor == "org.apache.logging.log4j"
        assert log4j.version == "2.14.1"
        assert log4j.language == "java"
        assert len(log4j.paths) == 1
        assert log4j.license_name == "Apache-2.0"

        # 漏洞（去重后应为 2 个：CUSTOM-ID-0003、CUSTOM-ID-0005）
        assert len(result.vulnerabilities) == 2
        vuln_ids = {v.id for v in result.vulnerabilities}
        assert vuln_ids == {"CUSTOM-ID-0003", "CUSTOM-ID-0005"}

        # 验证漏洞详情
        log4shell = [
            v for v in result.vulnerabilities if v.id == "CUSTOM-ID-0003"
        ][0]
        assert log4shell.cve_id == "CVE-2021-44228"
        assert log4shell.component_name == "log4j-core"

    def test_parse_no_depends(
        self, parser: OpenSCAResultParser
    ):
        """解析没有 depends 的数据。"""
        result = parser.parse(
            {"info": {"tool": "test"}, "depends": None}
        )
        assert result.components == []
        assert result.vulnerabilities == []

    def test_parse_missing_fields(
        self, parser: OpenSCAResultParser
    ):
        """解析缺少字段的数据。"""
        raw = {
            "info": {"tool": "test", "version": "1.0"},
            "depends": [
                {
                    "name": "test-lib",
                    # 缺少 version、vendor 等
                }
            ],
        }
        result = parser.parse(raw)
        assert len(result.components) == 1
        assert result.components[0].name == "test-lib"
        assert result.components[0].version == ""

    def test_parse_info_time_formats(
        self, parser: OpenSCAResultParser
    ):
        """解析不同时间格式。"""

        # ISO 格式
        raw = {"info": {"tool": "test", "version": "1.0", "time": "2025-07-18T14:30:00Z"}, "depends": []}
        result = parser.parse(raw)
        assert result.scan_time is not None

        # 无时间
        raw = {"info": {"tool": "test"}, "depends": []}
        result = parser.parse(raw)
        assert result.scan_time is None

    def test_parse_licenses_list_of_dicts(
        self, parser: OpenSCAResultParser
    ):
        """解析 licenses 作为字典列表。"""
        raw = {
            "info": {"tool": "test"},
            "depends": [
                {
                    "name": "lib-a",
                    "version": "1.0",
                    "vendor": "org.x",
                    "licenses": [{"name": "MIT", "spdx_id": "MIT"}],
                }
            ],
        }
        result = parser.parse(raw)
        assert result.components[0].license_name == "MIT"
        assert result.components[0].license_spdx_id == "MIT"

    def test_parse_deduplicates_vulnerabilities(
        self, parser: OpenSCAResultParser
    ):
        """验证漏洞去重。"""
        raw = {
            "info": {"tool": "test"},
            "depends": [
                {
                    "name": "lib-a",
                    "version": "1.0",
                    "vendor": "org.x",
                    "vulnerabilities": [
                        {"id": "VULN-001", "cve_id": "CVE-2023-0001"}
                    ],
                },
                {
                    "name": "lib-b",
                    "version": "2.0",
                    "vendor": "org.y",
                    "vulnerabilities": [
                        {"id": "VULN-001", "cve_id": "CVE-2023-0001"}
                    ],
                },
            ],
        }
        result = parser.parse(raw)
        assert len(result.vulnerabilities) == 1


class TestScanEngine:
    """测试扫描引擎。"""

    @pytest.fixture
    def engine(self) -> ScanEngine:
        return ScanEngine(mock=True)

    def test_engine_init(self):
        """验证引擎初始化。"""
        engine = ScanEngine(
            mock=True,
            enable_cn_vuln=True,
            enable_malicious=False,
        )
        assert engine.mock is True
        assert engine.enable_cn_vuln is True
        assert engine.enable_malicious is False

    def test_engine_run_mock(
        self, engine: ScanEngine, sample_opensca_json: dict
    ):
        """Mock 模式下的完整扫描流程。"""
        from unittest.mock import MagicMock

        # Mock pipeline.run() to return proper values
        mock_pipeline = MagicMock()
        mock_pipeline.run.return_value = ([], [])
        engine._create_pipeline = MagicMock(return_value=mock_pipeline)

        with patch.object(
            engine, "_create_renderers"
        ) as mock_renderers:
            mock_renderers.return_value = {}

            with patch(
                "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
            ) as mock_wrapper:
                mock_wrapper_instance = MagicMock()
                mock_wrapper_instance.scan.return_value = (
                    sample_opensca_json
                )
                mock_wrapper.return_value = mock_wrapper_instance

                with TemporaryDirectory() as tmpdir:
                    # 使用临时目录作为项目路径（绕过路径验证）
                    project_dir = tmpdir

                    report = engine.run(
                        project_path=project_dir,
                        output_formats=["json"],
                        output_dir=tmpdir,
                    )

                    assert report is not None
                    assert report.tool_name == "opensca-cli"

    def test_engine_generates_report(
        self, sample_opensca_json: dict
    ):
        """引擎生成报告文件。"""
        with TemporaryDirectory() as tmpdir:
            engine = ScanEngine(mock=True)
            with patch(
                "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
            ) as mock_wrapper:
                mock_instance = MagicMock()
                mock_instance.scan.return_value = sample_opensca_json
                mock_wrapper.return_value = mock_instance

                report = engine.run(
                    project_path=tmpdir,
                    output_formats=["json"],
                    output_dir=tmpdir,
                )

                # 验证报告文件存在
                files = list(Path(tmpdir).glob("*.json"))
                assert len(files) > 0
                assert report.total_components > 0

    def test_engine_builds_correct_report_structure(
        self, engine: ScanEngine
    ):
        """验证 Report 结构完整性（使用 demo 数据）。"""

        # 构建简化的原始数据
        raw_data = {
            "info": {
                "tool": "opensca-cli",
                "version": "1.0.0",
                "time": "2025-01-01T00:00:00Z",
            },
            "depends": [
                {
                    "name": "test-lib",
                    "vendor": "org.test",
                    "version": "1.0.0",
                    "language": "java",
                    "path": [],
                    "licenses": [{"name": "MIT", "spdx_id": "MIT"}],
                    "vulnerabilities": [],
                }
            ],
        }

        # 构建 parser → pipeline → calculator → report
        # 测试 pipeline 运行
        with patch(
            "opensca_scanner.cli.scan_engine.OpenSCAWrapper"
        ) as mock_wrapper:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = raw_data
            mock_wrapper.return_value = mock_instance

            with TemporaryDirectory() as tmpdir:
                report = engine.run(
                    project_path=tmpdir,
                    output_formats=["json"],
                    output_dir=tmpdir,
                )

                assert report.project_name is not None
                assert isinstance(report.overall_score, float)
                assert isinstance(report.overall_level, str)

    def test_engine_with_demo_file(
        self, demo_data_file: str
    ):
        """使用 demo 文件路径创建引擎。"""
        engine = ScanEngine(mock=True, db_demo_path=demo_data_file)
        assert engine.db_demo_path == demo_data_file
        assert engine.mock is True

    def test_engine_selective_rules(self):
        """验证选择性地启禁规则。"""
        engine = ScanEngine(
            enable_cn_vuln=True,
            enable_malicious=False,
            enable_source_risk=False,
            enable_version_policy=True,
            enable_license_check=False,
        )
        pipeline = engine._create_pipeline()
        rule_ids = [r.rule_id for r in pipeline.rules]
        assert "CN_VULN_001" in rule_ids
        assert "MALICIOUS_001" not in rule_ids
        assert "VERSION_POLICY_001" in rule_ids
        assert "LICENSE_CHECK_001" not in rule_ids


class TestCLI:
    """测试 CLI 命令。"""

    @pytest.fixture
    def runner(self):
        from typer.testing import CliRunner
        return CliRunner()

    def test_version(self, runner):
        """测试 version 命令。"""
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "OpenSCA Scanner" in result.stdout

    def test_scan_mock(self, runner, sample_opensca_json):
        """通过 Typer CLI 测试 mock 扫描。"""
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmpdir, patch(
            "opensca_scanner.cli.entry.ScanEngine"
        ) as mock_engine_cls:
            mock_engine = MagicMock()
            from opensca_scanner.core.models import (
                Report,
            )

            # 模拟 report
            mock_report = MagicMock(spec=Report)
            mock_report.total_components = 3
            mock_report.all_findings = []
            mock_report.overall_score = 85.0
            mock_report.overall_level = "low"
            mock_engine.run.return_value = mock_report
            mock_engine_cls.return_value = mock_engine

            result = runner.invoke(
                app,
                [
                    "scan",
                    "/test/path",
                    "--format",
                    "json",
                    "-o",
                    str(tmpdir),
                ],
            )
            assert result.exit_code == 0
            assert "扫描完成" in result.stdout


class TestCLIJsonStdout:
    """测试 CLI JSON stdout 输出。"""

    @pytest.fixture
    def runner(self):
        from typer.testing import CliRunner
        return CliRunner()

    def _make_mock_report(self, project_name: str = "test-project") -> MagicMock:
        """创建带完整字段的 mock Report 对象。"""
        mock_dim_scores = MagicMock(spec=DimensionScores)
        mock_dim_scores.vulnerability_density = 0.0
        mock_dim_scores.exploit_difficulty = 0.0
        mock_dim_scores.malicious_risk = 0.0
        mock_dim_scores.license_risk = 0.0
        mock_dim_scores.source_risk = 0.0
        mock_dim_scores.version_policy = 0.0
        mock_dim_scores.deprecated = 0.0

        mock_report = MagicMock()
        mock_report.project_name = project_name
        mock_report.scan_time = datetime(2025, 1, 1, 0, 0, 0)
        mock_report.total_components = 3
        mock_report.vulnerable_components = 1
        mock_report.all_findings = []
        mock_report.overall_score = 85.0
        mock_report.overall_level = "low"
        mock_report.tool_name = "OpenSCA Scanner"
        mock_report.engine_version = "1.0.0"
        mock_report.dimension_scores = mock_dim_scores
        mock_report.enhanced_components = []
        mock_report.sbom_entries = []
        mock_report.executive_summary = None
        mock_report.compliance_results = None
        return mock_report

    def test_json_stdout_output(self, runner, sample_opensca_json):
        """验证 --json-stdout 输出有效 JSON 到 stdout。"""
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmpdir, patch(
            "opensca_scanner.cli.entry.ScanEngine"
        ) as mock_engine_cls:
            mock_engine = MagicMock()
            mock_report = self._make_mock_report("dummy-project")
            mock_engine.run.return_value = mock_report
            mock_engine_cls.return_value = mock_engine

            result = runner.invoke(
                app,
                [
                    "scan",
                    "dummy-project",
                    "--format", "json",
                    "--json-stdout",
                    "-o", str(tmpdir),
                ],
            )
            assert result.exit_code == 0
            assert result.output.strip().startswith("{")
            import json as _json
            data = _json.loads(result.output)
            assert "project_name" in data

    def test_json_stdout_parsable(self, runner, sample_opensca_json):
        """验证 stdout 输出的 JSON 可被 jq 等工具解析。"""
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmpdir, patch(
            "opensca_scanner.cli.entry.ScanEngine"
        ) as mock_engine_cls:
            mock_engine = MagicMock()
            mock_report = self._make_mock_report("test-project")
            mock_engine.run.return_value = mock_report
            mock_engine_cls.return_value = mock_engine

            result = runner.invoke(
                app,
                [
                    "scan",
                    "test-project",
                    "--format", "json",
                    "--json-stdout",
                    "-o", str(tmpdir),
                ],
            )
            import json as _json
            try:
                data = _json.loads(result.output)
                assert "project_name" in data
            except _json.JSONDecodeError:
                pytest.fail("stdout 输出不是有效 JSON")

    def test_json_stdout_not_affects_html(self, runner, sample_opensca_json):
        """--json-stdout 不影响 HTML 格式的功能。"""
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmpdir, patch(
            "opensca_scanner.cli.entry.ScanEngine"
        ) as mock_engine_cls:
            mock_engine = MagicMock()
            mock_report = self._make_mock_report("test-project")
            mock_engine.run.return_value = mock_report
            mock_engine_cls.return_value = mock_engine

            result = runner.invoke(
                app,
                [
                    "scan",
                    "test-project",
                    "--format", "html,json",
                    "--json-stdout",
                    "-o", str(tmpdir),
                ],
            )
            # 命令应正常完成
            assert result.exit_code == 0
            # stdout 应包含 JSON
            assert result.output.strip().startswith("{")


class TestLicenseResolutionOrder:
    """许可证补全必须发生在规则之前（否则规则永远看不到补全结果）。

    为什么值得一条专门的顺序测试：这个顺序错了不会报错、不会有异常，只会让
    "许可证类规则产出恒为 0"——把离线快照/本地 LICENSE 铺好也毫无变化，
    是最难从现象反推的一类缺陷。
    """

    def test_license_fields_resolved_before_pipeline_run(
        self, sample_opensca_json: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        order: list[str] = []

        from opensca_scanner.core import license_resolver
        from opensca_scanner.core.pipeline import Pipeline

        real_resolve = license_resolver.resolve_license_fields

        def spy_resolve(
            components,
            project_path,
            max_lookups=license_resolver.MAX_LOOKUPS,
            **kwargs,
        ):
            order.append("resolve_license_fields")
            return real_resolve(components, project_path, max_lookups, **kwargs)

        real_run = Pipeline.run

        def spy_run(self, opensca_result):
            order.append("pipeline.run")
            return real_run(self, opensca_result)

        monkeypatch.setattr(license_resolver, "resolve_license_fields", spy_resolve)
        monkeypatch.setattr(Pipeline, "run", spy_run)

        engine = ScanEngine(mock=True)
        with patch("opensca_scanner.cli.scan_engine.OpenSCAWrapper") as mock_wrapper:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = sample_opensca_json
            mock_wrapper.return_value = mock_instance

            engine.run(
                project_path=str(tmp_path),
                output_formats=["json"],
                output_dir=str(tmp_path),
            )

        # 只能锚定「首次补全」：4b-3 的幂等兜底调用也走同一函数（跳过已有许可证的组件），
        # 故 order 里 expect 会出现两次 resolve —— 关键是第一次必须在 pipeline.run 之前。
        assert order[:2] == ["resolve_license_fields", "pipeline.run"]


class TestScanDataReadinessReporting:
    """数据就绪与许可证通道降级必须随报告露出（C6）。

    为什么值得专门测：这两种情况都不报错、不影响 COMPLETED，只表现为"某类规则 0 产出"，
    是最容易让现场误判成"扫了没问题"的一类。
    """

    def test_report_carries_data_readiness(
        self, sample_opensca_json: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 空规则目录 → 所有数据表都未就绪
        monkeypatch.setenv("OPENSCA_RULES_DIR", str(tmp_path))

        engine = ScanEngine(mock=True)
        with patch("opensca_scanner.cli.scan_engine.OpenSCAWrapper") as mock_wrapper:
            mock_wrapper.return_value.scan.return_value = sample_opensca_json

            report = engine.run(
                project_path=str(tmp_path),
                output_formats=["json"],
                output_dir=str(tmp_path),
            )

        readiness = report.detector_status["dataReadiness"]
        assert readiness["license_db"]["present"] is False
        assert readiness["license_db"]["path"].endswith("license_db.json")

    def test_offline_registry_skip_is_recorded_as_degradation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from opensca_scanner.core import scan_degradations

        scan_degradations.reset()
        monkeypatch.setenv("OPENSCA_NETWORK_MODE", "offline")
        for env in ("OPENSCA_NPM_REGISTRY", "OPENSCA_PYPI_MIRROR", "OPENSCA_MAVEN_MIRROR"):
            monkeypatch.delenv(env, raising=False)
        monkeypatch.setenv("OPENSCA_RULES_DIR", str(tmp_path))

        # 组件不带许可证 → 走注册表通道 → 离线应被跳过并记降级
        scan_json = {
            "info": {"tool": "opensca-cli", "version": "v3.0.11", "time": "2025-07-18T14:30:00Z"},
            "depends": [
                {
                    "name": "no-license-pkg",
                    "version": "1.0.0",
                    "language": "npm",
                    "path": ["/project/package.json"],
                }
            ],
        }

        engine = ScanEngine(mock=True)
        with patch("opensca_scanner.cli.scan_engine.OpenSCAWrapper") as mock_wrapper:
            mock_wrapper.return_value.scan.return_value = scan_json

            report = engine.run(
                project_path=str(tmp_path),
                output_formats=["json"],
                output_dir=str(tmp_path),
            )

        degradations = report.detector_status.get("degradations", [])
        assert any(item["engine"] == "license" for item in degradations)


class TestDependencyComponentInjection:
    """依赖清单必须在规则**之前**注入组件清单。

    为什么值得测试：组件为空时规则是"逐组件"驱动的，依赖类规则一次都不会被调用；
    此前组件只在 pipeline 之后由引擎结果反推（实测 scan 57：EOL 表已加载 22 条，
    规则阶段组件仍为 0 → 0 产出）。顺序错了不报错，只表现为"规则 0 产出"。
    """

    def test_dependency_components_injected_before_pipeline_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from opensca_scanner.core.pipeline import Pipeline

        order: list[str] = []
        seen: dict[str, int] = {}
        doc = {
            "components": [
                {"name": "lodash", "version": "4.17.11", "purl": "pkg:npm/lodash@4.17.11"}
            ]
        }

        def fake_collect(self, project_path):
            order.append("collect_dependency_document")
            return doc

        real_run = Pipeline.run

        def spy_run(self, opensca_result):
            order.append("pipeline.run")
            seen["components_at_pipeline"] = len(opensca_result.components)
            return real_run(self, opensca_result)

        monkeypatch.setattr(ScanEngine, "_collect_dependency_document", fake_collect)
        monkeypatch.setattr(Pipeline, "run", spy_run)

        engine = ScanEngine(mock=True)
        with patch("opensca_scanner.cli.scan_engine.OpenSCAWrapper") as mock_wrapper:
            # 目标本身不产出任何组件（模拟"核心 SCA 走 demo"）
            mock_wrapper.return_value.scan.return_value = {"info": {}, "depends": []}

            report = engine.run(
                project_path=str(tmp_path),
                output_formats=["json"],
                output_dir=str(tmp_path),
            )

        assert order[:2] == ["collect_dependency_document", "pipeline.run"]
        assert seen["components_at_pipeline"] == 1
        assert report.total_components >= 1
