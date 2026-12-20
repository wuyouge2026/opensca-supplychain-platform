"""Trivy 引擎单元测试。"""

import json
import subprocess

from opensca_scanner.core.engines.trivy_engine import TrivyEngine


class TestTrivyEngine:
    """测试 TrivyEngine 核心逻辑。"""

    def test_init_default(self):
        """默认初始化。"""
        engine = TrivyEngine()
        assert engine.trivy_path == "trivy"
        assert engine.severity == "CRITICAL,HIGH,MEDIUM,LOW"

    def test_init_custom_path(self):
        """自定义路径初始化。"""
        engine = TrivyEngine(trivy_path="/usr/local/bin/trivy")
        assert engine.trivy_path == "/usr/local/bin/trivy"

    def test_init_with_scan_type(self):
        """scan_type 参数初始化。"""
        engine = TrivyEngine(scan_type="image")
        assert engine.scan_type == "image"
        engine2 = TrivyEngine(scan_type="fs")
        assert engine2.scan_type == "fs"

    def test_build_command_fs(self):
        """fs 模式命令。"""
        engine = TrivyEngine(trivy_path="/opt/trivy", scan_type="fs")
        cmd = engine._build_command("/path/to/project")
        assert cmd[1] == "fs"

    def test_build_command_image(self):
        """image 模式命令。"""
        engine = TrivyEngine(trivy_path="/opt/trivy", scan_type="image")
        cmd = engine._build_command("alpine:3.18")
        assert cmd[1] == "image"
        assert "alpine:3.18" in cmd

    def test_scan_image_calls_build_with_image(self, monkeypatch):
        """scan_image 使用 image 子命令。"""
        captured_cmds = []

        def mock_run(*args, **kwargs):
            captured_cmds.append(args[0])
            class MockResult:
                returncode = 0
                stdout = '{"Results": []}'
                stderr = ""
            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)
        engine = TrivyEngine(trivy_path="trivy", scan_type="image")
        engine.scan_image("nginx:latest")
        assert any("image" in cmd for cmd in captured_cmds)

    def test_normalize_severity(self):
        """严重级别标准化。"""
        engine = TrivyEngine()
        assert engine._normalize_severity("CRITICAL") == "critical"
        assert engine._normalize_severity("HIGH") == "high"
        assert engine._normalize_severity("MEDIUM") == "medium"
        assert engine._normalize_severity("LOW") == "low"
        assert engine._normalize_severity("INFO") == "info"

    def test_build_command_default(self):
        """默认命令构建。"""
        engine = TrivyEngine(trivy_path="/opt/trivy")
        cmd = engine._build_command("/path/to/project")
        assert cmd[0] == "/opt/trivy"
        assert cmd[1] == "fs"
        assert cmd[2] == "/path/to/project"
        assert "--format" in cmd
        assert "json" in cmd

    def test_build_command_vuln_type_os(self):
        """OS 包类型命令。"""
        engine = TrivyEngine(trivy_path="trivy", vuln_type="os")
        cmd = engine._build_command("/test")
        assert "--vuln-type" in cmd
        idx = cmd.index("--vuln-type")
        assert cmd[idx + 1] == "os"

    def test_parse_output_empty(self):
        """空输出解析。"""
        engine = TrivyEngine()
        findings = engine._parse_output('{"Results": []}')
        assert len(findings) == 0

    def test_parse_output_invalid_json(self):
        """无效 JSON 必须上抛（不得静默当作 0 漏洞）。"""
        import pytest
        engine = TrivyEngine()
        with pytest.raises(ValueError):
            engine._parse_output("not json")

    def test_parse_output_with_vulns(self):
        """正常输出解析。"""
        engine = TrivyEngine()
        sample_output = json.dumps({
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Type": "npm",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "lodash",
                            "InstalledVersion": "4.17.20",
                            "FixedVersion": "4.17.21",
                            "Severity": "HIGH",
                            "Title": "Prototype pollution",
                            "Description": "A vulnerability in lodash...",
                            "References": ["https://nvd.nist.gov/vuln/detail/CVE-2024-0001"],
                        }
                    ],
                }
            ]
        })
        findings = engine._parse_output(sample_output)
        assert len(findings) == 1
        assert findings[0]["id"] == "CVE-2024-0001"
        assert findings[0]["package_name"] == "lodash"
        assert findings[0]["severity"] == "high"
        assert findings[0]["source"] == "trivy"

    def test_is_available_not_found(self):
        """不可用的 trivy 返回 False。"""
        engine = TrivyEngine(trivy_path="/nonexistent/trivy")
        assert not engine.is_available()

    def test_mock_output_structure(self):
        """模拟输出结构完整性。"""
        engine = TrivyEngine()
        mock = engine.scan_fs_mock()
        assert len(mock) >= 1
        assert "id" in mock[0]
        assert "severity" in mock[0]
        assert "package_name" in mock[0]
        assert "source" in mock[0]
        assert mock[0]["source"] == "trivy"


class TestTrivyIntegration:
    """Trivy 集成测试（Mock CLI）。"""

    def test_scan_fs_with_mock_stdout(self, monkeypatch):
        """模拟 trivy CLI stdout。"""
        def mock_run(*args, **kwargs):
            class MockResult:
                returncode = 0
                stdout = json.dumps({
                    "Results": [{
                        "Target": "go.mod",
                        "Type": "gomod",
                        "Vulnerabilities": [{
                            "VulnerabilityID": "CVE-2025-TEST",
                            "PkgName": "test-pkg",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "1.1.0",
                            "Severity": "CRITICAL",
                            "Title": "Test vuln",
                            "Description": "Test description",
                            "References": [],
                        }],
                    }]
                })
                stderr = ""
            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)

        engine = TrivyEngine(trivy_path="trivy")
        findings = engine.scan_fs("/tmp/test")
        assert len(findings) == 1
        assert findings[0]["id"] == "CVE-2025-TEST"


class TestResultMerger:
    """测试结果合并。"""

    def test_merge_empty(self):
        """空列表合并。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        merger = ResultMerger()
        result = merger.merge_vulnerabilities([], [])
        assert len(result) == 0

    def test_merge_deduplicate(self):
        """相同 CVE 去重。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        merger = ResultMerger()
        existing = [{"id": "CVE-2024-0001", "title": "Old", "source": "opensca"}]
        new = [{"id": "CVE-2024-0001", "title": "New Details", "source": "trivy"}]
        result = merger.merge_vulnerabilities(existing, new)
        assert len(result) == 1
        # 应该保留第一个
        assert result[0]["title"] == "Old"

    def test_merge_append_new(self):
        """不同 CVE 都保留。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        merger = ResultMerger()
        existing = [{"id": "CVE-2024-0001", "title": "Vuln A"}]
        new = [{"id": "CVE-2024-0002", "title": "Vuln B"}]
        result = merger.merge_vulnerabilities(existing, new)
        assert len(result) == 2

    def test_merge_to_findings(self):
        """Trivy 发现转 Finding。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        merger = ResultMerger()
        calc = ScoreCalculator()
        trivy_findings = [
            {
                "id": "CVE-2024-TEST",
                "severity": "high",
                "title": "Test vuln",
                "package_name": "pkg-a",
                "package_version": "1.0.0",
                "fixed_version": "1.1.0",
                "cvss_score": 7.5,
            }
        ]
        findings = merger.merge_to_findings(trivy_findings, calc)
        assert len(findings) == 1
        assert findings[0].rule_id == "CVE-2024-TEST"
        assert findings[0].category == "vulnerability"
        assert findings[0].component_name == "pkg-a"
        assert "trivy" in findings[0].rule_name.lower() or "trivy" in findings[0].description.lower()


class TestScanConfig:
    """G-14：trivy config（IaC/镜像配置合规）解析。"""

    def _patch_run(self, monkeypatch, stdout: str):
        proc = subprocess.CompletedProcess(args=["trivy"], returncode=0, stdout=stdout, stderr="")
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: proc)

    def test_parses_misconfigurations(self, monkeypatch, tmp_path):
        doc = {
            "Results": [{
                "Target": "Dockerfile",
                "Misconfigurations": [{
                    "ID": "AVD-DS-0002",
                    "Title": "ADD instead of COPY",
                    "Description": "Using ADD is error-prone",
                    "Resolution": "Use COPY instead",
                    "Severity": "HIGH",
                    "References": [{"URL": "https://avd.aquasec.com/misconfig/ds0002"}],
                }],
            }]
        }
        self._patch_run(monkeypatch, json.dumps(doc))
        engine = TrivyEngine(trivy_path="trivy")
        out = engine.scan_config(str(tmp_path))
        assert len(out) == 1
        f = out[0]
        assert f["rule_id"] == "misconfig.AVD-DS-0002"
        assert f["severity"] == "high"
        assert f["component_name"] == "Dockerfile"
        assert f["recommendation"] == "Use COPY instead"

    def test_empty_output_no_findings(self, monkeypatch, tmp_path):
        self._patch_run(monkeypatch, "")
        engine = TrivyEngine(trivy_path="trivy")
        assert engine.scan_config(str(tmp_path)) == []

    def test_invalid_json_no_findings(self, monkeypatch, tmp_path):
        self._patch_run(monkeypatch, "not-json")
        engine = TrivyEngine(trivy_path="trivy")
        assert engine.scan_config(str(tmp_path)) == []
