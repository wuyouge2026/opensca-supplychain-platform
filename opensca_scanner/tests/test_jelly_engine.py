"""Jelly 引擎单元测试。"""

import json
import os
import subprocess
import tempfile

import pytest

from opensca_scanner.core.engines.jelly_engine import (
    JellyEngine,
    default_vulnerabilities_path,
)


class TestJellyEngine:
    """测试 JellyEngine 核心逻辑。"""

    def test_init_default(self):
        """默认初始化。"""
        engine = JellyEngine()
        assert engine.jelly_path == "jelly"
        # 未显式指定时回落到随包样例
        assert engine.vulnerabilities_path.endswith("jelly-vulnerabilities.json")
        assert os.path.isfile(engine.vulnerabilities_path)
        assert engine.vulnerabilities_from_default is True
        assert engine.ignore_dependencies is True
        assert engine.timeout == 300

    def test_explicit_vulnerabilities_path_wins(self):
        """显式传的漏洞模式文件优先，不被随包样例覆盖。"""
        engine = JellyEngine(vulnerabilities_path="/etc/jelly/vulns.json")
        assert engine.vulnerabilities_path == "/etc/jelly/vulns.json"
        assert engine.vulnerabilities_from_default is False

    def test_bundled_vulnerabilities_sample_is_parseable(self):
        """随包样例必须是合法 JSON 数组，且每条都带 id 来源（osv.id 或 npm.url）。

        jelly 取漏洞 id 时读 osv.id / npm.url，两者都没有会直接抛异常。
        """
        path = default_vulnerabilities_path()
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        assert isinstance(data, list) and data, "样例不能是空数组"
        for idx, entry in enumerate(data):
            assert isinstance(entry, dict), f"第 {idx} 条不是对象"
            assert "osv" in entry or "npm" in entry, f"第 {idx} 条缺 osv/npm，jelly 会取不到 id"

    def test_init_custom_path(self):
        """自定义路径初始化。"""
        engine = JellyEngine(
            jelly_path="/usr/local/bin/jelly",
            vulnerabilities_path="/etc/jelly/vulns.json",
            ignore_dependencies=False,
            timeout=600,
        )
        assert engine.jelly_path == "/usr/local/bin/jelly"
        assert engine.vulnerabilities_path == "/etc/jelly/vulns.json"
        assert engine.ignore_dependencies is False
        assert engine.timeout == 600

    def test_build_command_default(self):
        """默认命令构建。"""
        engine = JellyEngine(
            jelly_path="/opt/jelly",
            vulnerabilities_path="/tmp/vulns.json",
        )
        cmd = engine._build_command("/path/to/project", "/tmp/matches.json")
        assert cmd[0] == "/opt/jelly"
        assert "--vulnerabilities" in cmd
        assert cmd[cmd.index("--vulnerabilities") + 1] == "/tmp/vulns.json"
        assert "--matches-file" in cmd
        assert cmd[cmd.index("--matches-file") + 1] == "/tmp/matches.json"
        assert "--timeout" in cmd
        assert "--ignore-dependencies" in cmd
        assert cmd[-1] == "/path/to/project"

    def test_build_command_no_ignore_deps(self):
        """不禁用依赖的命令构建。"""
        engine = JellyEngine(
            jelly_path="jelly",
            vulnerabilities_path="/tmp/vulns.json",
            ignore_dependencies=False,
            timeout=120,
        )
        cmd = engine._build_command("/test/project", "/tmp/out.json")
        assert "--ignore-dependencies" not in cmd
        assert cmd[cmd.index("--timeout") + 1] == "120"
        assert cmd[-1] == "/test/project"

    def test_parse_matches_empty(self):
        """空匹配解析。"""
        engine = JellyEngine()
        findings = engine._parse_matches("{}")
        assert len(findings) == 0

    def test_parse_matches_invalid_json(self):
        """无效 JSON 不应崩溃。"""
        engine = JellyEngine()
        findings = engine._parse_matches("not json")
        assert len(findings) == 0

    def test_parse_matches_with_findings(self):
        """正常匹配解析（含多个位置）。"""
        engine = JellyEngine()
        sample = json.dumps({
            "GHSA-xxxx-xxxx-xxxx": [
                "src/app.js:15:5:15:40",
                "src/utils.js:42:10:42:25",
            ],
        })
        findings = engine._parse_matches(sample)
        assert len(findings) == 1
        assert findings[0]["vuln_id"] == "GHSA-xxxx-xxxx-xxxx"
        assert findings[0]["match_count"] == 2
        assert len(findings[0]["locations"]) == 2
        assert findings[0]["file_name"] == "src/app.js"
        assert findings[0]["source"] == "jelly"

    def test_parse_matches_cve_finding(self):
        """CVE 发现 severity=high。"""
        engine = JellyEngine()
        sample = json.dumps({
            "CVE-2024-0001": [
                "src/vuln.js:10:1:10:50",
            ],
        })
        findings = engine._parse_matches(sample)
        assert len(findings) == 1
        assert findings[0]["severity"] == "high"
        assert findings[0]["cvss_score"] == 7.0
        assert "CVE" in findings[0]["description"]

    def test_parse_matches_ghsa_finding(self):
        """GHSA 发现 severity=medium。"""
        engine = JellyEngine()
        sample = json.dumps({
            "GHSA-xxxx-xxxx-xxxx": [
                "src/router.js:100:1:100:50",
            ],
        })
        findings = engine._parse_matches(sample)
        assert len(findings) == 1
        assert findings[0]["severity"] == "medium"
        assert findings[0]["cvss_score"] == 5.0
        assert "模式匹配" in findings[0]["description"]

    def test_parse_matches_multiple_vulns(self):
        """多个漏洞 ID 同时解析。"""
        engine = JellyEngine()
        sample = json.dumps({
            "CVE-2024-0001": ["src/a.js:1:1:1:10"],
            "GHSA-aaaa-bbbb-cccc": ["src/b.js:2:2:2:20"],
            "CVE-2025-0002": ["src/c.js:3:3:3:30"],
        })
        findings = engine._parse_matches(sample)
        assert len(findings) == 3
        ids = [f["vuln_id"] for f in findings]
        assert "CVE-2024-0001" in ids
        assert "GHSA-aaaa-bbbb-cccc" in ids
        assert "CVE-2025-0002" in ids

    def test_is_available_not_found(self):
        """不可用的 jelly 返回 False。"""
        engine = JellyEngine(jelly_path="/nonexistent/jelly")
        assert not engine.is_available()

    def test_mock_output_structure(self):
        """mock 输出完整性。"""
        engine = JellyEngine()
        mock = engine.scan_mock()
        assert len(mock) == 2
        for item in mock:
            assert "id" in item
            assert "severity" in item
            assert "vuln_id" in item
            assert "locations" in item
            assert "match_count" in item
            assert "file_name" in item
            assert "source" in item
            assert item["source"] == "jelly"
            assert "description" in item
        # CVE 应该是 high，GHSA 应该是 medium
        assert mock[0]["severity"] == "high"
        assert mock[1]["severity"] == "medium"


class TestJellyIntegration:
    """Jelly 集成测试（Mock CLI）。"""

    def test_scan_with_mock_stdout(self, monkeypatch):
        """模拟 subprocess + matches 文件。"""
        def mock_run(*args, **kwargs):
            cmd_list = args[0] if args else kwargs.get("args", [])
            matches_file = None
            for i, arg in enumerate(cmd_list):
                if arg == "--matches-file" and i + 1 < len(cmd_list):
                    matches_file = cmd_list[i + 1]
                    break

            if matches_file:
                mock_data = {
                    "CVE-2025-TEST": [
                        "src/test.js:10:5:10:30",
                    ],
                    "GHSA-test-test-test": [
                        "src/other.js:20:1:20:45",
                    ],
                }
                with open(matches_file, "w", encoding="utf-8") as f:
                    json.dump(mock_data, f)

            class MockResult:
                returncode = 0
                stdout = ""
                stderr = ""

            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)

        with tempfile.TemporaryDirectory() as tmpdir:
            # 创建临时漏洞模式文件
            vulns_file = os.path.join(tmpdir, "vulns.json")
            with open(vulns_file, "w", encoding="utf-8") as f:
                json.dump([{"osv": {"id": "CVE-2025-TEST"}}], f)

            engine = JellyEngine(
                jelly_path="jelly",
                vulnerabilities_path=vulns_file,
            )
            findings = engine.scan(tmpdir)
            assert len(findings) == 2
            ids = [f["vuln_id"] for f in findings]
            assert "CVE-2025-TEST" in ids
            assert "GHSA-test-test-test" in ids

    def test_scan_no_vulns_path_uses_bundled_default(self, monkeypatch):
        """未设置漏洞模式文件时改用随包样例，而不是直接返回空。

        语义变更（2026-09-23）：以前“没传 vulns 就跳过”；现在会拿
        ``rules/jelly-vulnerabilities.json`` 去跑，所以这里断言命令里确实带了随包样例，
        而 CLI 缺失时仍按既有约定抛 FileNotFoundError。
        """
        captured = {}

        def mock_run(*args, **kwargs):
            captured["cmd"] = args[0] if args else kwargs.get("args", [])
            raise FileNotFoundError("jelly 不存在")

        monkeypatch.setattr(subprocess, "run", mock_run)

        engine = JellyEngine(jelly_path="jelly")
        assert engine.vulnerabilities_from_default is True
        with pytest.raises(FileNotFoundError):
            engine.scan("/some/path")
        cmd = captured["cmd"]
        passed = cmd[cmd.index("--vulnerabilities") + 1]
        assert passed.endswith("jelly-vulnerabilities.json")
        assert passed == engine.vulnerabilities_path

    def test_scan_non_zero_exit(self, monkeypatch):
        """返回码非 0/1 不应崩溃。"""
        def mock_run(*args, **kwargs):
            cmd_list = args[0] if args else kwargs.get("args", [])
            matches_file = None
            for i, arg in enumerate(cmd_list):
                if arg == "--matches-file" and i + 1 < len(cmd_list):
                    matches_file = cmd_list[i + 1]
                    break

            if matches_file:
                with open(matches_file, "w", encoding="utf-8") as f:
                    json.dump({"CVE-TEST": ["src/a.js:1:1:1:10"]}, f)

            class MockResult:
                returncode = 2
                stdout = ""
                stderr = "error occurred"

            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)

        with tempfile.TemporaryDirectory() as tmpdir:
            vulns_file = os.path.join(tmpdir, "vulns.json")
            with open(vulns_file, "w", encoding="utf-8") as f:
                json.dump([{"osv": {"id": "CVE-TEST"}}], f)

            engine = JellyEngine(
                jelly_path="jelly",
                vulnerabilities_path=vulns_file,
            )
            findings = engine.scan(tmpdir)
            assert len(findings) == 1

    def test_scan_vulns_file_not_exists(self, monkeypatch):
        """漏洞模式文件不存在返回空列表。"""
        engine = JellyEngine(
            jelly_path="jelly",
            vulnerabilities_path="/nonexistent/vulns.json",
        )
        findings = engine.scan("/some/path")
        assert len(findings) == 0


class TestResultMergerJelly:
    """测试结果合并器对 Jelly 的支持。"""

    def test_merge_to_findings_basic(self):
        """基本转换。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        merger = ResultMerger()
        calc = ScoreCalculator()
        jelly_findings = [
            {
                "id": "CVE-2024-TEST",
                "title": "Jelly: CVE-2024-TEST",
                "description": "Jelly 检测到 CVE-2024-TEST 匹配",
                "severity": "high",
                "cvss_score": 7.0,
                "vuln_id": "CVE-2024-TEST",
                "locations": [
                    "src/app.js:15:5:15:40",
                ],
                "match_count": 1,
                "file_name": "src/app.js",
                "source": "jelly",
            }
        ]
        findings = merger.merge_to_findings_jelly(jelly_findings, calc)
        assert len(findings) == 1
        assert findings[0].rule_id == "CVE-2024-TEST"
        assert findings[0].category == "vulnerability"
        assert findings[0].severity == "high"
        assert "[Jelly]" in findings[0].description
        assert "1 处匹配" in findings[0].description
        assert findings[0].extra_data["source"] == "jelly"
        assert findings[0].extra_data["vuln_id"] == "CVE-2024-TEST"
        assert len(findings[0].extra_data["locations"]) == 1

    def test_merge_to_findings_multiple_locations(self):
        """多位置匹配。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        merger = ResultMerger()
        calc = ScoreCalculator()
        jelly_findings = [
            {
                "id": "GHSA-multi",
                "title": "Jelly: GHSA-multi",
                "description": "Jelly 检测到 GHSA-multi 模式匹配",
                "severity": "medium",
                "cvss_score": 5.0,
                "vuln_id": "GHSA-multi",
                "locations": [
                    "src/a.js:10:5:10:30",
                    "src/b.js:20:1:20:50",
                    "src/c.js:30:3:30:45",
                ],
                "match_count": 3,
                "file_name": "src/a.js",
                "source": "jelly",
            }
        ]
        findings = merger.merge_to_findings_jelly(jelly_findings, calc)
        assert len(findings) == 1
        assert findings[0].extra_data["match_count"] == 3
        assert len(findings[0].extra_data["locations"]) == 3
        assert "3 处匹配" in findings[0].description
        assert findings[0].recommendation == "请审查 src/a.js 中的 GHSA-multi 漏洞匹配"

    def test_merge_to_findings_empty_locations(self):
        """空位置。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        merger = ResultMerger()
        calc = ScoreCalculator()
        jelly_findings = [
            {
                "id": "CVE-EMPTY",
                "title": "Jelly: CVE-EMPTY",
                "description": "Jelly 检测到 CVE-EMPTY 匹配",
                "severity": "high",
                "cvss_score": 7.0,
                "vuln_id": "CVE-EMPTY",
                "locations": [],
                "match_count": 0,
                "file_name": "",
                "source": "jelly",
            }
        ]
        findings = merger.merge_to_findings_jelly(jelly_findings, calc)
        assert len(findings) == 1
        assert findings[0].extra_data["match_count"] == 0
        assert len(findings[0].extra_data["locations"]) == 0
        assert findings[0].extra_data["file_name"] == ""
        assert findings[0].component_name == ""
