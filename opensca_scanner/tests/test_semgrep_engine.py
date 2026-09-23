"""Semgrep 引擎单元测试。"""

import json
import subprocess

from opensca_scanner.core.engines.semgrep_engine import SemgrepEngine


class TestSemgrepEngine:
    """测试 SemgrepEngine 核心逻辑。"""

    def test_init_default(self):
        """默认初始化。"""
        engine = SemgrepEngine()
        assert engine.semgrep_path == "semgrep"
        assert engine.config == "auto"
        assert engine.severity == "ERROR,WARNING,INFO"
        assert engine.timeout == 300

    def test_init_custom_path(self):
        """自定义路径初始化。"""
        engine = SemgrepEngine(semgrep_path="/usr/local/bin/semgrep")
        assert engine.semgrep_path == "/usr/local/bin/semgrep"

        engine2 = SemgrepEngine(semgrep_path="semgrep", config="/path/to/rules")
        assert engine2.config == "/path/to/rules"

    def test_normalize_severity(self):
        """严重级别标准化：ERROR->high, WARNING->medium, INFO->info。"""
        engine = SemgrepEngine()
        assert engine._normalize_severity("ERROR") == "high"
        assert engine._normalize_severity("WARNING") == "medium"
        assert engine._normalize_severity("INFO") == "info"
        # 不识别级别原样返回
        assert engine._normalize_severity("CRITICAL") == "critical"
        assert engine._normalize_severity("LOW") == "low"

    def test_build_command_default(self):
        """默认命令构建。"""
        engine = SemgrepEngine(semgrep_path="/opt/semgrep")
        cmd = engine._build_command("/path/to/project")
        assert cmd[0] == "/opt/semgrep"
        assert cmd[1] == "scan"
        assert cmd[2] == "--json"
        # semgrep 的 --severity 只接受单值，必须逐个展开（历史 bug：整串传入导致 SAST 一直 0 结果）
        severities = [cmd[i + 1] for i, value in enumerate(cmd) if value == "--severity"]
        assert severities == ["ERROR", "WARNING", "INFO"]
        assert "--no-git-ignore" in cmd
        assert "--no-rewrite-rule-ids" in cmd
        assert cmd[-1] == "/path/to/project"
        # auto config 不传 --config
        assert "--config" not in cmd

    def test_build_command_custom_config(self):
        """自定义 config 路径。"""
        engine = SemgrepEngine(
            semgrep_path="semgrep",
            config="/custom/rules.yaml",
        )
        cmd = engine._build_command("/test")
        assert "--config" in cmd
        idx = cmd.index("--config")
        assert cmd[idx + 1] == "/custom/rules.yaml"

    def test_build_command_max_memory(self):
        """自定义最大内存。"""
        engine = SemgrepEngine(semgrep_path="semgrep", max_memory=500)
        cmd = engine._build_command("/test")
        assert "--max-memory" in cmd
        idx = cmd.index("--max-memory")
        assert cmd[idx + 1] == "500"

    def test_parse_output_empty(self):
        """空结果解析。"""
        engine = SemgrepEngine()
        findings = engine._parse_output('{"results": [], "paths": {"scanned": [], "skipped": []}}')
        assert len(findings) == 0

    def test_parse_output_invalid_json(self):
        """无效 JSON 不应崩溃。"""
        engine = SemgrepEngine()
        findings = engine._parse_output("not json")
        assert len(findings) == 0

    def test_parse_output_with_findings(self):
        """正常输出解析（含完整字段）。"""
        engine = SemgrepEngine()
        sample_output = json.dumps({
            "results": [
                {
                    "check_id": "python.lang.security.audit.audit-eval-use",
                    "path": "src/app.py",
                    "start": {"line": 15, "col": 5},
                    "end": {"line": 15, "col": 40},
                    "extra": {
                        "message": "Audit: `eval()` detected. Using eval may lead to RCE.",
                        "severity": "WARNING",
                        "metadata": {
                            "cve": "CVE-2024-xxxx",
                            "references": ["https://example.com/ref"],
                            "fix": "Use `ast.literal_eval()` instead",
                        },
                        "lines": "eval(user_input)",
                        "fixed_lines": ["ast.literal_eval(user_input)"],
                    },
                }
            ],
            "paths": {"scanned": ["src/app.py"], "skipped": []},
        })
        findings = engine._parse_output(sample_output)
        assert len(findings) == 1
        assert findings[0]["id"] == "python.lang.security.audit.audit-eval-use"
        assert findings[0]["file_path"] == "src/app.py"
        assert findings[0]["start_line"] == 15
        assert findings[0]["end_line"] == 15
        assert findings[0]["severity"] == "medium"
        assert findings[0]["category"] == "security"
        assert findings[0]["cve"] == "CVE-2024-xxxx"
        assert findings[0]["source"] == "semgrep"
        assert findings[0]["fix"] == "Use `ast.literal_eval()` instead"
        assert len(findings[0]["references"]) == 1
        assert findings[0]["code_snippet"] == "eval(user_input)"

    def test_parse_output_multiple_findings(self):
        """多个发现同时解析。"""
        engine = SemgrepEngine()
        sample_output = json.dumps({
            "results": [
                {
                    "check_id": "rule-1",
                    "path": "a.py",
                    "start": {"line": 1},
                    "end": {"line": 2},
                    "extra": {
                        "message": "Finding 1",
                        "severity": "ERROR",
                        "metadata": {},
                        "lines": "code1",
                    },
                },
                {
                    "check_id": "rule-2",
                    "path": "b.py",
                    "start": {"line": 10},
                    "end": {"line": 10},
                    "extra": {
                        "message": "Finding 2",
                        "severity": "INFO",
                        "metadata": {},
                        "lines": "code2",
                    },
                },
            ]
        })
        findings = engine._parse_output(sample_output)
        assert len(findings) == 2
        assert findings[0]["severity"] == "high"
        assert findings[1]["severity"] == "info"

    def test_is_available_not_found(self):
        """不可用的 semgrep 返回 False。"""
        engine = SemgrepEngine(semgrep_path="/nonexistent/semgrep")
        assert not engine.is_available()

    def test_mock_output_structure(self):
        """mock 输出完整性。"""
        engine = SemgrepEngine()
        mock = engine.scan_mock()
        assert len(mock) >= 1
        for item in mock:
            assert "id" in item
            assert "severity" in item
            assert "file_path" in item
            assert "source" in item
            assert item["source"] == "semgrep"
            assert "start_line" in item
            assert "end_line" in item

    def test_infer_category(self):
        """从 check_id 推断分类。"""
        engine = SemgrepEngine()
        assert engine._infer_category("python.lang.security.audit") == "security"
        assert engine._infer_category("python.lang.correctness.assert-on-tuple") == "code_quality"
        assert engine._infer_category("generic.secrets.security.detected-key") == "security"
        assert engine._infer_category("java.spring.bug-safety.sql-injection") == "bug"
        assert engine._infer_category("python.performance.slow-loop") == "performance"
        assert engine._infer_category("javascript.best-practice.no-console") == "best_practice"
        assert engine._infer_category("python.maintainability.long-function") == "maintainability"
        assert engine._infer_category("unknown.rule.id") == "code_quality"


class TestSemgrepIntegration:
    """Semgrep 集成测试（Mock CLI）。"""

    def test_scan_with_mock_stdout(self, monkeypatch):
        """模拟 subprocess.run 测试扫描流程。"""
        def mock_run(*args, **kwargs):
            class MockResult:
                returncode = 0
                stdout = json.dumps({
                    "results": [{
                        "check_id": "python.lang.security.audit.audit-eval-use",
                        "path": "src/app.py",
                        "start": {"line": 15, "col": 5},
                        "end": {"line": 15, "col": 40},
                        "extra": {
                            "message": "Audit: eval usage",
                            "severity": "WARNING",
                            "metadata": {},
                            "lines": "eval(data)",
                        },
                    }],
                    "paths": {"scanned": ["src/app.py"], "skipped": []},
                })
                stderr = ""
            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)

        engine = SemgrepEngine(semgrep_path="semgrep")
        findings = engine.scan("/tmp/test")
        assert len(findings) == 1
        assert findings[0]["id"] == "python.lang.security.audit.audit-eval-use"
        assert findings[0]["severity"] == "medium"
        assert findings[0]["source"] == "semgrep"

    def test_scan_non_zero_exit(self, monkeypatch):
        """非零退出码容错。"""
        def mock_run(*args, **kwargs):
            class MockResult:
                returncode = 1
                stdout = ""
                stderr = "some error"
            return MockResult()

        monkeypatch.setattr(subprocess, "run", mock_run)

        engine = SemgrepEngine(semgrep_path="semgrep")
        # 不应抛出异常，应返回空列表
        findings = engine.scan("/tmp/test")
        assert isinstance(findings, list)
        assert len(findings) == 0


class TestResultMergerSemgrep:
    """测试 Semgrep 结果合并。"""

    def test_merge_to_findings_semgrep_basic(self):
        """基本转换。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        merger = ResultMerger()
        calc = ScoreCalculator()
        semgrep_findings = [
            {
                "id": "python.lang.correctness.assert-on-tuple",
                "title": "Assert on tuple",
                "description": "Assert is always True on non-empty tuple.",
                "severity": "medium",
                "category": "code_quality",
                "file_path": "src/utils.py",
                "start_line": 42,
                "end_line": 42,
                "code_snippet": "assert (1 == 2, 'msg')",
                "fix": "",
                "cve": "",
                "source": "semgrep",
                "references": [],
            }
        ]
        findings = merger.merge_to_findings_semgrep(semgrep_findings, calc)
        assert len(findings) == 1
        assert findings[0].rule_id == "python.lang.correctness.assert-on-tuple"
        assert findings[0].category == "code_quality"
        assert findings[0].severity == "medium"
        assert "semgrep" in findings[0].rule_name.lower()
        assert "semgrep" in findings[0].description.lower()
        assert "utils.py" in findings[0].component_name

    def test_merge_to_findings_semgrep_with_cve(self):
        """含 CVE 的发现应归类为 vulnerability。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        merger = ResultMerger()
        calc = ScoreCalculator()
        semgrep_findings = [
            {
                "id": "generic.secrets.security.detected-private-key",
                "title": "Private key detected",
                "description": "Private key in repo.",
                "severity": "high",
                "category": "security",
                "file_path": "config/keys/id_rsa",
                "start_line": 1,
                "end_line": 5,
                "code_snippet": "-----BEGIN RSA KEY-----",
                "fix": "Remove key",
                "cve": "CVE-2024-9999",
                "source": "semgrep",
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-9999"],
            }
        ]
        findings = merger.merge_to_findings_semgrep(semgrep_findings, calc)
        assert len(findings) == 1
        # 有 CVE 的应归类为 vulnerability
        assert findings[0].category == "vulnerability"
        assert findings[0].severity == "high"
        assert findings[0].extra_data["cve"] == "CVE-2024-9999"

    def test_merge_to_findings_semgrep_with_fix(self):
        """含修复建议转换。"""
        from opensca_scanner.core.aggregator.result_merger import ResultMerger
        from opensca_scanner.core.scoring.calculator import ScoreCalculator

        merger = ResultMerger()
        calc = ScoreCalculator()
        semgrep_findings = [
            {
                "id": "python.lang.security.audit.eval-use",
                "title": "Eval usage",
                "description": "Eval detected.",
                "severity": "high",
                "category": "security",
                "file_path": "src/app.py",
                "start_line": 15,
                "end_line": 15,
                "code_snippet": "eval(x)",
                "fix": "Use ast.literal_eval()",
                "cve": "",
                "source": "semgrep",
                "references": [],
            }
        ]
        findings = merger.merge_to_findings_semgrep(semgrep_findings, calc)
        assert len(findings) == 1
        assert "ast.literal_eval" in findings[0].recommendation
        assert findings[0].extra_data["fix"] == "Use ast.literal_eval()"
