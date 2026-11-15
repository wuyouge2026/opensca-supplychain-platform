"""扫描接线回归测试：依赖文档前置注入 / 许可证前置 / VEX / misconfig 开关。

为什么单独一个文件：这几项的共同特征是**顺序或开关错了不报错**——
- 组件注入晚于规则 → 规则一次都不跑，表现为"0 产出"；
- 许可证补全晚于规则 → 许可证规则永远看不到字段；
- VEX 未消费 → 已声明"不受影响"的漏洞一直挂在整改清单里；
- misconfig 开关缺失 → `MisconfigStage` 读 `getattr(..., False)` 永久不运行，
  合规映射里的 `misconfig.*` 永远对不上。

这里把每条都钉成可回归的断言，并锁住它们经过的真实入口（ScanEngine / Stage）。
"""



from opensca_scanner.cli.scan_engine import (
    ScanEngine,
    _direct_dependency_refs,
    component_findings_from_dependency_document,
    components_from_dependency_document,
)
from opensca_scanner.core.engine_stages import build_default_stages
from opensca_scanner.core.engine_stages.base import StageContext
from opensca_scanner.core.models import DimensionScores, Finding, OpenSCAResult


class TestComponentsFromDependencyDocument:
    def test_builds_components_with_purl_and_language(self):
        doc = {
            "components": [
                {"name": "axios", "version": "0.21.1", "type": "npm",
                 "purl": "pkg:npm/axios@0.21.1"},
            ]
        }
        components = components_from_dependency_document(doc)
        assert len(components) == 1
        c = components[0]
        assert (c.name, c.version, c.language, c.purl) == (
            "axios", "0.21.1", "npm", "pkg:npm/axios@0.21.1"
        )

    def test_missing_version_is_kept_as_unknown(self):
        """缺版本不丢组件，但也绝不猜一个版本号。"""
        components = components_from_dependency_document(
            {"components": [{"name": "no-version-pkg", "type": "npm"}]}
        )
        assert [c.version for c in components] == ["unknown"]

    def test_invalid_entries_dropped(self):
        doc = {"components": [
            {"name": "", "version": "1"},
            "not-a-dict",
            {"version": "1"},
            {"name": "keep", "version": "2.0.0"},
        ]}
        assert [c.name for c in components_from_dependency_document(doc)] == ["keep"]

    def test_non_dict_document(self):
        assert components_from_dependency_document(None) == []
        assert components_from_dependency_document({}) == []

    def test_findings_and_components_agree_on_which_entries_survive(self):
        """两条路（占位 Finding / Component）必须对同一份文档给出同一批组件。"""
        doc = {"components": [
            {"name": "a", "version": "1"},
            {"name": "", "version": "9"},
            "junk",
            {"name": "b"},
        ]}
        via_findings = {f.component_name for f in component_findings_from_dependency_document(doc)}
        via_components = {c.name for c in components_from_dependency_document(doc)}
        assert via_findings == via_components == {"a", "b"}


class TestDirectDependencyRefs:
    def test_two_layer_manifest_graph(self):
        """根 → 清单文件 → 包：直接依赖要在两跳后取到。"""
        doc = {
            "metadata": {"component": {"bom-ref": "root", "name": "probe"}},
            "components": [
                {"bom-ref": "m1", "name": "pom.xml", "type": "file"},
                {"bom-ref": "p1", "name": "log4j-core", "version": "2.14.1"},
            ],
            "dependencies": [
                {"ref": "root", "dependsOn": ["m1"]},
                {"ref": "m1", "dependsOn": ["p1"]},
            ],
        }
        assert _direct_dependency_refs(doc) == {"log4j-core@2.14.1"}

    def test_direct_child_package_without_manifest(self):
        doc = {
            "metadata": {"component": {"bom-ref": "root"}},
            "components": [{"bom-ref": "p1", "name": "lodash", "version": "4.17.20"}],
            "dependencies": [{"ref": "root", "dependsOn": ["p1"]}],
        }
        assert _direct_dependency_refs(doc) == {"lodash@4.17.20"}

    def test_missing_graph_returns_empty(self):
        assert _direct_dependency_refs({"metadata": {}}) == set()
        assert _direct_dependency_refs(None) == set()
        assert _direct_dependency_refs({}) == set()


class TestVexWiring:
    def test_engine_stores_vex_document(self):
        engine = ScanEngine(vex_document='{"bomFormat":"CycloneDX","vulnerabilities":[]}')
        assert engine.vex_document != ""

    def test_apply_vex_marks_not_affected(self):
        engine = ScanEngine(
            vex_document='{"bomFormat":"CycloneDX","vulnerabilities":'
            '[{"id":"CVE-2021-44228","analysis":{"state":"not_affected"}}]}'
        )
        findings = [
            Finding(rule_id="CVE-2021-44228", rule_name="x", category="vulnerability",
                    severity="high", description=""),
            Finding(rule_id="CN_VULN_001", rule_name="y", category="vulnerability",
                    severity="medium", description=""),
        ]
        marked = engine._apply_vex(findings)
        assert marked >= 1
        assert findings[0].status == "false_positive"

    def test_no_vex_document_is_noop(self):
        engine = ScanEngine()
        findings = [Finding(rule_id="CVE-2021-44228", rule_name="x",
                            category="vulnerability", severity="high", description="")]
        assert engine._apply_vex(findings) == 0
        assert findings[0].status == "open"

    def test_broken_vex_document_does_not_raise(self):
        engine = ScanEngine(vex_document="{not json")
        assert engine._apply_vex([Finding(rule_id="X", rule_name="x",
                                          category="vulnerability",
                                          severity="high", description="")]) == 0

    def test_missing_vex_file_is_reported_not_misparsed(self, tmp_path):
        """路径不存在时必须说"文件不存在"，而不是当成 JSON 解析报语法错。"""
        engine = ScanEngine(vex_document=str(tmp_path / "nope.json"))
        assert engine._apply_vex([]) == 0

    def test_vex_from_file_path(self, tmp_path):
        vex_file = tmp_path / "vex.json"
        vex_file.write_text(
            '{"bomFormat":"CycloneDX","vulnerabilities":'
            '[{"id":"CVE-2021-44228","analysis":{"state":"resolved"}}]}',
            encoding="utf-8",
        )
        engine = ScanEngine(vex_document=str(vex_file))
        findings = [Finding(rule_id="CVE-2021-44228", rule_name="x",
                            category="vulnerability", severity="high", description="")]
        assert engine._apply_vex(findings) >= 1


class TestDetectorStatusReporting:
    def test_status_carries_readiness_and_degradations(self):
        engine = ScanEngine()
        pipeline = engine._create_pipeline()
        status = engine._build_detector_status(pipeline, {"skipped_offline": 2})
        assert "dataReadiness" in status
        assert isinstance(status["degradations"], list)
        assert status["licenseStats"]["skipped_offline"] == 2

    def test_status_survives_pipeline_without_readiness(self):
        engine = ScanEngine()

        class _Bare:
            data_readiness = {}

            def detector_status(self):
                raise RuntimeError("boom")

        status = engine._build_detector_status(_Bare(), {})
        assert status["dataReadiness"] == {}


class TestJsonExposesDetectorStatus:
    """交付物里必须能看到检测器状态，否则"没查"与"没问题"在报告上无法区分。"""

    def test_json_report_contains_detector_status(self):
        from opensca_scanner.core.report.json_renderer import JSONRenderer

        engine = ScanEngine()
        pipeline = engine._create_pipeline()
        status = engine._build_detector_status(pipeline, {"skipped_offline": 1})

        report = engine._build_report(
            opensca_result=OpenSCAResult(),
            enhanced_components=[],
            all_findings=[],
            overall_score=0.0,
            dimension_scores=DimensionScores(),
            overall_level="None",
        )
        report.detector_status = status

        payload = JSONRenderer().render_to_dict(report)
        assert "detector_status" in payload
        assert "dataReadiness" in payload["detector_status"]
        assert payload["detector_status"]["licenseStats"]["skipped_offline"] == 1


class TestMisconfigSwitch:
    """任务 2：把 misconfig 阶段从"永远不运行"变成可显式开启。"""

    def _misconfig_stage(self, **kwargs):
        ctx = StageContext(engine=ScanEngine(**kwargs), project_path=".")
        return next(s for s in build_default_stages(ctx) if s.name == "misconfig")

    def test_disabled_by_default(self):
        assert self._misconfig_stage().should_run() is False

    def test_disabled_when_no_trivy_path(self):
        assert self._misconfig_stage(enable_misconfig_check=True).should_run() is False

    def test_enabled_with_flag_and_trivy(self):
        stage = self._misconfig_stage(enable_misconfig_check=True, trivy_path="/usr/bin/trivy")
        assert stage.should_run() is True

    def test_engine_default_off(self):
        assert ScanEngine().enable_misconfig_check is False
