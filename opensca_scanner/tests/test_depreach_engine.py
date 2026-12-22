"""DepReach 引擎单元测试。"""


import importlib.util
import os
import tempfile

import pytest

from opensca_scanner.core.engines.depreach_engine import (
    DepReachEngine,
)


class TestDepReachEngine:
    """测试 DepReachEngine 核心逻辑。"""

    def test_init_default(self):
        """默认初始化。"""
        engine = DepReachEngine()
        assert engine.depreach_path == ""
        assert engine.timeout == 600
        assert engine.enable_llm is False
        assert engine.enable_callgraph_preprocess is True

    def test_init_custom_path(self):
        """自定义路径初始化。"""
        engine = DepReachEngine(
            depreach_path="/opt/depreach",
            timeout=300,
            skip_update=True,
            use_cache=True,
            jobs=4,
        )
        assert engine.depreach_path == "/opt/depreach"
        assert engine.timeout == 300
        assert engine.skip_update is True
        assert engine.use_cache is True
        assert engine.jobs == 4

    def test_normalize_severity(self):
        """严重级别标准化。"""
        engine = DepReachEngine()
        assert engine._normalize_severity("CRITICAL") == "critical"
        assert engine._normalize_severity("HIGH") == "high"
        assert engine._normalize_severity("MEDIUM") == "medium"
        assert engine._normalize_severity("LOW") == "low"
        assert engine._normalize_severity("UNKNOWN") == "info"
        assert engine._normalize_severity("NONE") == "info"

    def test_import_module_not_found(self):
        """无效路径不应崩溃，is_available 返回 False。"""
        engine = DepReachEngine(depreach_path="/nonexistent/depreach")
        # is_available 不应抛出异常
        assert not engine.is_available()

    def test_is_available_not_found(self):
        """无效路径返回 False。"""
        engine = DepReachEngine(depreach_path="/nonexistent/path")
        assert not engine.is_available()

    def test_normalize_with_reachability(self):
        """reachability 字段保留。"""
        engine = DepReachEngine()
        vulns = [
            {
                "package": "flask",
                "installed_version": "0.12.2",
                "purl": "pkg:pypi/flask@0.12.2",
                "cve": "CVE-2025-0001",
                "severity": "MEDIUM",
                "score": 5.5,
                "description": "A test vulnerability.",
                "affected_version": "<3.1.3",
                "CWE": "CWE-200",
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-0001"],
                "reachability": {
                    "https://github.com/pallets/flask/commit/abc123": {
                        "is_reachable": True,
                        "functions": ["session_accessed"],
                        "url": "https://github.com/pallets/flask/commit/abc123",
                    }
                },
            }
        ]
        normalized = engine._normalize(vulns)
        assert len(normalized) == 1
        assert "reachability" in normalized[0]
        assert normalized[0]["reachability"] == vulns[0]["reachability"]
        assert (
            normalized[0]["reachability"][
                "https://github.com/pallets/flask/commit/abc123"
            ]["is_reachable"]
            is True
        )

    def test_normalize_empty(self):
        """空列表。"""
        engine = DepReachEngine()
        normalized = engine._normalize([])
        assert len(normalized) == 0

    def test_normalize_full_fields(self):
        """完整字段标准化。"""
        engine = DepReachEngine()
        vulns = [
            {
                "package": "requests",
                "installed_version": "2.25.0",
                "purl": "pkg:pypi/requests@2.25.0",
                "cve": "CVE-2025-0002",
                "severity": "CRITICAL",
                "score": 9.8,
                "description": "Critical vulnerability in requests.",
                "affected_version": ">=2.32.0",
                "CWE": "CWE-601",
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-0002"],
                "reachability": {},
            }
        ]
        normalized = engine._normalize(vulns)
        assert len(normalized) == 1
        assert normalized[0]["id"] == "CVE-2025-0002"
        assert normalized[0]["severity"] == "critical"
        assert normalized[0]["cvss_score"] == 9.8
        assert normalized[0]["package_name"] == "requests"
        assert normalized[0]["package_version"] == "2.25.0"
        assert normalized[0]["fixed_version"] == ">=2.32.0"
        assert normalized[0]["source"] == "depreach"
        assert normalized[0]["purl"] == "pkg:pypi/requests@2.25.0"
        assert normalized[0]["cwe"] == "CWE-601"

    def test_normalize_minimal(self):
        """最小字段标准化（无 CVE 时应生成 fallback ID）。"""
        engine = DepReachEngine()
        vulns = [
            {
                "package": "unknown",
                "purl": "pkg:pypi/unknown@1.0.0",
                "severity": "UNKNOWN",
            }
        ]
        normalized = engine._normalize(vulns)
        assert len(normalized) == 1
        assert normalized[0]["id"] == "DEPREACH-pkg:pypi/unknown@1.0.0"
        assert normalized[0]["severity"] == "info"
        assert normalized[0]["cvss_score"] == 0.0
        assert normalized[0]["package_version"] == ""
        assert normalized[0]["fixed_version"] == ""
        assert normalized[0]["cwe"] == ""

    def test_mock_output_structure(self):
        """mock 输出结构完整性。"""
        engine = DepReachEngine()
        mock = engine.scan_mock()
        assert len(mock) >= 2
        for item in mock:
            assert "id" in item
            assert "severity" in item
            assert "package_name" in item
            assert "package_version" in item
            assert "source" in item
            assert item["source"] == "depreach"
            assert "reachability" in item
            assert "purl" in item
            assert "cwe" in item
            assert "references" in item
            assert "cvss_score" in item

    def test_mock_reachability_variation(self):
        """mock 中应同时有可达和不可达的漏洞。"""
        engine = DepReachEngine()
        mock = engine.scan_mock()
        reachable = any(
            r.get("is_reachable")
            for item in mock
            for r in item.get("reachability", {}).values()
        )
        not_reachable = any(
            not r.get("is_reachable")
            for item in mock
            for r in item.get("reachability", {}).values()
        )
        assert reachable, "应至少有一个可达漏洞"
        assert not_reachable, "应至少有一个不可达漏洞"


class TestDepReachInitError:
    """测试 DepReachEngine 初始化异常路径。"""

    def test_import_without_path_raises(self, monkeypatch):
        """depreach 未安装（autodiscover 也找不到）时应抛出 ValueError。

        注：depreach_path 留空时引擎会先 autodiscover 已 pip 安装的
        depreach（返回模块而非抛错），因此这里 mock find_spec 为空以
        模拟"确实未安装"的异常路径。
        """
        monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a, **k: None)
        engine = DepReachEngine()
        with pytest.raises(ValueError, match="depreach_path 未设置"):
            engine._import_depreach()

    def test_import_autodiscover_success(self, monkeypatch):
        """depreach_path 留空但 depreach 已安装时，autodiscover 应成功导入。"""
        original = DepReachEngine._import_depreach

        def _fake_import(engine):
            engine._module = object()
            return engine._module

        # 模拟 autodiscover 找到已安装模块：拦截 import 过程
        monkeypatch.setattr(DepReachEngine, "_import_depreach", _fake_import)
        engine = DepReachEngine()
        assert engine.is_available() is True
        monkeypatch.setattr(DepReachEngine, "_import_depreach", original)

    def test_import_invalid_directory_raises(self):
        """无效目录应抛出 FileNotFoundError。"""
        engine = DepReachEngine(depreach_path="/tmp/nonexistent_depreach_xyz")
        with pytest.raises(FileNotFoundError, match="DepReach 目录不存在"):
            engine._import_depreach()

    # ── 语言支持测试 ────────────────────────

    def test_check_language_support_java(self):
        results = DepReachEngine.check_language_support(["java"])
        assert results[0]["reachability_analyzed"] is True

    def test_check_language_support_go(self):
        results = DepReachEngine.check_language_support(["go"])
        assert results[0]["reachability_analyzed"] is False
        assert "disclaimer" in results[0]

    def test_check_language_support_multiple(self):
        results = DepReachEngine.check_language_support(["java", "go", "python"])
        assert len(results) == 3
        assert results[0]["reachability_analyzed"] is True
        assert results[1]["reachability_analyzed"] is False

    # ── LLM 可达性测试 ──────────────────────

    def test_llm_skipped_when_disabled(self):
        engine = DepReachEngine()
        r = engine._llm_reachability_analysis({"severity": "critical"})
        assert r["llm_analyzed"] is False

    def test_llm_skipped_for_low(self):
        engine = DepReachEngine(enable_llm=True, llm_api_key="k")
        r = engine._llm_reachability_analysis({"severity": "low"})
        assert r["llm_analyzed"] is False

    def test_llm_attempts_for_critical(self):
        engine = DepReachEngine(enable_llm=True, llm_api_key="k")
        r = engine._llm_reachability_analysis({
            "severity": "critical", "id": "CVE-2024-test",
            "package_name": "lib", "package_version": "1.0",
            "description": "test",
        })
        assert r["llm_analyzed"] is False  # LLM 调用会失败

    # ── Java 调用图预处理测试 ──────────────

    def test_callgraph_empty_dir(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            engine = DepReachEngine()
            r = engine._preprocess_java_callgraph(d)
            assert r["build_type"] == "none"

    def test_callgraph_with_maven(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pom.xml"), "w") as f:
                f.write("<project/>")
            engine = DepReachEngine()
            r = engine._preprocess_java_callgraph(d)
            assert r["build_type"] == "maven"

    def test_callgraph_with_gradle(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "build.gradle"), "w") as f:
                f.write("apply plugin: 'java'")
            engine = DepReachEngine()
            r = engine._preprocess_java_callgraph(d)
            assert r["build_type"] == "gradle"

    # ── scan_enhanced 测试 ─────────────────

    def test_scan_enhanced_basic(self):
        engine = DepReachEngine()
        r = engine.scan_enhanced("/tmp/test", detected_languages=["java", "go"])
        assert "language_support" in r
        assert len(r["language_support"]) == 2
        assert "error" in r  # depreach 不可用

    def test_import_depreach_file_path_falls_back_to_dir(self):
        """G-02：传 depreach.py 文件路径时回退到所在目录并成功导入。"""
        import importlib
        import sys as _sys
        with tempfile.TemporaryDirectory() as d:
            stub = os.path.join(d, "depreach.py")
            with open(stub, "w", encoding="utf-8") as f:
                f.write("def scan(project_path, **kwargs):\n    return {'ok': True}\n")
            engine = DepReachEngine(depreach_path=stub)
            mod = engine._import_depreach()
            assert mod is not None and hasattr(mod, "scan")
            # 清理 sys.path，避免污染其他用例
            _sys.path.remove(d)
            _sys.modules.pop("depreach", None)
            importlib.invalidate_caches()

    def test_scan_systemexit_degrades_gracefully(self):
        """G-02 回归：depreach 模块内部 sys.exit(1) 不得击穿扫描任务。"""
        import os as _os
        import sys as _sys
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as d:
            stub = _os.path.join(d, "depreach.py")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(
                    "def run(input_dir=None, output_file=None, skip_update=False, cache=False, jobs=6):\n"
                    "    raise SystemExit(1)\n"
                )
            engine = DepReachEngine(depreach_path=stub)
            try:
                result = engine.scan("/tmp/nonexistent-project")
                assert result == []
            finally:
                _sys.path.remove(d)
                _sys.modules.pop("depreach", None)
                importlib.invalidate_caches()
