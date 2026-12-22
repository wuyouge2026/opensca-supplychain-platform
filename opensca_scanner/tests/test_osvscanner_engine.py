"""OSV-Scanner 引擎单元测试。"""

import json
import subprocess
import tempfile

from opensca_scanner.core.engines.osvscanner_engine import OSVScannerEngine


class TestOSVScannerEngine:
    """测试 OSVScannerEngine 核心逻辑。"""

    def test_init_default(self):
        """默认初始化。"""
        engine = OSVScannerEngine()
        assert engine.osvscanner_path == "osv-scanner"
        assert engine.recursive is True
        assert engine.timeout == 300

    def test_init_custom_path(self):
        """自定义路径初始化。"""
        engine = OSVScannerEngine(osvscanner_path="/usr/local/bin/osv-scanner")
        assert engine.osvscanner_path == "/usr/local/bin/osv-scanner"
        assert engine.recursive is True

    def test_normalize_severity(self):
        """严重级别标准化。"""
        engine = OSVScannerEngine()
        assert engine._normalize_severity("CRITICAL") == "critical"
        assert engine._normalize_severity("HIGH") == "high"
        assert engine._normalize_severity("MEDIUM") == "medium"
        assert engine._normalize_severity("LOW") == "low"
        assert engine._normalize_severity("UNKNOWN") == "info"
        assert engine._normalize_severity("NONE") == "info"

    def test_build_command_default(self):
        """默认命令构建。"""
        engine = OSVScannerEngine(osvscanner_path="/opt/osv-scanner")
        cmd = engine._build_command("/path/to/project", "/tmp/output.json")
        assert cmd[0] == "/opt/osv-scanner"
        assert cmd[1] == "scan"
        assert cmd[2] == "source"
        assert "--format" in cmd
        assert "json" in cmd
        assert "--output" in cmd
        assert "-r" in cmd
        assert cmd[-1] == "/path/to/project"

    def test_build_command_no_recursive(self):
        """非递归模式命令构建。"""
        engine = OSVScannerEngine(osvscanner_path="osv-scanner", recursive=False)
        cmd = engine._build_command("/test", "/tmp/out.json")
        assert "-r" not in cmd
        assert cmd[-1] == "/test"

    def test_build_command_binary_mode(self):
        """二进制扫描模式命令构建。"""
        engine = OSVScannerEngine(osvscanner_path="osv-scanner")
        cmd = engine._build_command("/test", "/tmp/out.json", binary_mode=True)
        assert "--call-analysis=all" in cmd
        assert cmd[-1] == "/test"

    def test_build_command_normal_mode(self):
        """正常模式不应包含 --call-analysis。"""
        engine = OSVScannerEngine(osvscanner_path="osv-scanner")
        cmd = engine._build_command("/test", "/tmp/out.json", binary_mode=False)
        assert "--call-analysis=all" not in cmd

    def test_parse_output_empty(self):
        """空结果解析。"""
        engine = OSVScannerEngine()
        findings = engine._parse_output('{"results": []}')
        assert len(findings) == 0

    def test_parse_output_invalid_json(self):
        """无效 JSON 不应崩溃。"""
        engine = OSVScannerEngine()
        findings = engine._parse_output("not json")
        assert len(findings) == 0

    def test_parse_output_with_vulns(self):
        """正常输出解析（含完整字段）。"""
        engine = OSVScannerEngine()
        sample_output = json.dumps({
            "results": [
                {
                    "source": {"path": "/project/go.mod", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {
                                "name": "lodash",
                                "version": "4.17.20",
                                "ecosystem": "npm",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-xxx-xxxx-xxxx",
                                    "aliases": ["CVE-2024-0001"],
                                    "summary": "Prototype Pollution in lodash",
                                    "details": "A vulnerability in lodash permits prototype pollution.",
                                    "database_specific": {"severity": "HIGH"},
                                    "severity": [
                                        {
                                            "type": "CVSS_V3",
                                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                        }
                                    ],
                                    "references": [
                                        {"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"}
                                    ],
                                    "affected": [
                                        {
                                            "ranges": [
                                                {
                                                    "type": "ECOSYSTEM",
                                                    "events": [
                                                        {"introduced": "0"},
                                                        {"fixed": "4.17.21"},
                                                    ],
                                                }
                                            ]
                                        }
                                    ],
                                }
                            ],
                            "groups": [
                                {
                                    "ids": ["GHSA-xxx-xxxx-xxxx"],
                                    "aliases": ["CVE-2024-0001"],
                                    "max_severity": "HIGH",
                                }
                            ],
                        }
                    ],
                }
            ]
        })
        findings = engine._parse_output(sample_output)
        assert len(findings) == 1
        assert findings[0]["id"] == "CVE-2024-0001"
        assert findings[0]["osv_id"] == "GHSA-xxx-xxxx-xxxx"
        assert findings[0]["package_name"] == "lodash"
        assert findings[0]["package_version"] == "4.17.20"
        assert findings[0]["ecosystem"] == "npm"
        assert findings[0]["severity"] == "high"
        assert findings[0]["fixed_version"] == "4.17.21"
        assert findings[0]["source"] == "osv-scanner"
        assert len(findings[0]["references"]) == 1

    def test_parse_output_called_analysis(self):
        """call analysis 解析（called=True）。"""
        engine = OSVScannerEngine()
        sample_output = json.dumps({
            "results": [
                {
                    "source": {"path": "/project/go.mod", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-aaa",
                                    "aliases": ["CVE-2024-0001"],
                                    "summary": "Test vuln",
                                    "details": "Test",
                                }
                            ],
                            "groups": [
                                {
                                    "ids": ["GHSA-aaa"],
                                    "max_severity": "HIGH",
                                    "experimental_analysis": {
                                        "GHSA-aaa": {"called": True, "unimportant": False}
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        })
        findings = engine._parse_output(sample_output)
        assert len(findings) == 1
        assert findings[0]["is_called"] is True

    def test_parse_output_not_called(self):
        """未调用分析（called=False）。"""
        engine = OSVScannerEngine()
        sample_output = json.dumps({
            "results": [
                {
                    "source": {"path": "/project/go.mod", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "debug", "version": "2.6.9", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-bbb",
                                    "aliases": ["CVE-2024-0002"],
                                    "summary": "ReDoS",
                                    "details": "ReDoS in debug",
                                }
                            ],
                            "groups": [
                                {
                                    "ids": ["GHSA-bbb"],
                                    "max_severity": "MEDIUM",
                                    "experimental_analysis": {
                                        "GHSA-bbb": {"called": False, "unimportant": False}
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        })
        findings = engine._parse_output(sample_output)
        assert len(findings) == 1
        assert findings[0]["is_called"] is False

    def test_is_available_not_found(self):
        """不可用的 osv-scanner 返回 False。"""
        engine = OSVScannerEngine(osvscanner_path="/nonexistent/osv-scanner")
        assert not engine.is_available()

    def test_mock_output_structure(self):
        """mock 输出完整性。"""
        engine = OSVScannerEngine()
        mock = engine.scan_mock()
        assert len(mock) == 2
        for item in mock:
            assert "id" in item
            assert "severity" in item

    def test_mock_binary_structure(self):
        """二进制 mock 输出完整性。"""
        engine = OSVScannerEngine()
        mock = engine.scan_mock(binary_mode=True)
        assert len(mock) == 2
        for item in mock:
            assert "id" in item
            assert "ecosystem" in item
            assert item["ecosystem"] == "binary"
            assert item["is_called"] is True
            assert "package_name" in item
            assert "package_version" in item
            assert "source" in item
            assert item["source"] == "osv-scanner"
            assert "osv_id" in item
            assert "is_called" in item
            assert "references" in item


class TestOSVScannerIntegration:
    """OSV-Scanner 集成测试（Mock CLI）。"""

    def test_scan_with_mock_stdout(self, monkeypatch):
        """模拟 subprocess + 输出文件。"""

        def mock_run(*args, **kwargs):
            # 创建临时输出文件以模拟 osv-scanner 行为
            cmd_list = args[0] if args else kwargs.get("args", [])
            output_file = None
            for i, arg in enumerate(cmd_list):
                if arg == "--output" and i + 1 < len(cmd_list):
                    output_file = cmd_list[i + 1]
                    break

            if output_file:
                mock_data = {
                    "results": [
                        {
                            "source": {"path": "/project/go.mod", "type": "lockfile"},
                            "packages": [
                                {
                                    "package": {"name": "test-pkg", "version": "1.0.0", "ecosystem": "npm"},
                                    "vulnerabilities": [
                                        {
                                            "id": "GHSA-test",
                                            "aliases": ["CVE-2025-TEST"],
                                            "summary": "Test vulnerability",
                                            "details": "Test description",
                                        }
                                    ],
                                    "groups": [
                                        {
                                            "ids": ["GHSA-test"],
                                            "max_severity": "CRITICAL",
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump(mock_data, f)

            class MockResult:
                returncode = 1  # 发现漏洞
                stdout = ""
                stderr = ""

            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)

        # 使用临时目录作为项目路径
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = OSVScannerEngine(osvscanner_path="osv-scanner")
            findings = engine.scan(tmpdir)
            assert len(findings) == 1
            assert findings[0]["id"] == "CVE-2025-TEST"
            assert findings[0]["package_name"] == "test-pkg"
            assert findings[0]["severity"] == "critical"

    def test_scan_non_zero_exit(self, monkeypatch):
        """返回码 1 不应崩溃（osv-scanner 返回 1 表示发现漏洞）。"""

        def mock_run(*args, **kwargs):
            cmd_list = args[0] if args else kwargs.get("args", [])
            output_file = None
            for i, arg in enumerate(cmd_list):
                if arg == "--output" and i + 1 < len(cmd_list):
                    output_file = cmd_list[i + 1]
                    break

            if output_file:
                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump({"results": []}, f)

            class MockResult:
                returncode = 1
                stdout = ""
                stderr = ""

            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)

        with tempfile.TemporaryDirectory() as tmpdir:
            engine = OSVScannerEngine(osvscanner_path="osv-scanner")
            findings = engine.scan(tmpdir)
            assert len(findings) == 0  # 不应崩溃，返回空列表


