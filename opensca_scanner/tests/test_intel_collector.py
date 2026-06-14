"""多源情报采集单元测试。"""

from unittest.mock import MagicMock, patch

from opensca_scanner.core.intel.intel_collector import (
    IntelCollector,
    get_intel_state,
    run_intel_cycle,
    save_intel_state,
)


class TestIntelCollector:
    """情报采集器测试。"""

    def setup_method(self):
        self.collector = IntelCollector()

    # ── 包名匹配 ──────────────────────────────

    def test_match_package_name_exact(self):
        assert IntelCollector._match_package_name("log4j-core", "log4j-core")
        assert IntelCollector._match_package_name("lodash", "lodash")

    def test_match_package_name_substring(self):
        assert IntelCollector._match_package_name("log4j", "log4j-core")

    def test_match_package_name_no_match(self):
        assert not IntelCollector._match_package_name("openssl", "log4j-core")
        assert not IntelCollector._match_package_name("", "test")

    # ── 版本范围匹配 ──────────────────────────

    def test_check_version_exact(self):
        assert IntelCollector._check_version_in_range("1.0.0", ["1.0.0"], [])

    def test_check_version_in_range_simple(self):
        ranges = [{"type": "ecosystem", "introduced": "1.0.0", "fixed": "2.0.0"}]
        assert IntelCollector._check_version_in_range("1.5.0", [], ranges)
        assert not IntelCollector._check_version_in_range("2.0.0", [], ranges)
        assert not IntelCollector._check_version_in_range("0.9.0", [], ranges)

    def test_check_version_in_range_no_fixed(self):
        ranges = [{"type": "ecosystem", "introduced": "1.0.0", "fixed": ""}]
        assert IntelCollector._check_version_in_range("2.0.0", [], ranges)

    def test_check_version_no_ranges(self):
        assert not IntelCollector._check_version_in_range("1.0.0", [], [])

    # ── 级别标签 ──────────────────────────────

    def test_severity_label(self):
        assert IntelCollector._severity_label("critical") == "极危"
        assert IntelCollector._severity_label("high") == "高危"
        assert IntelCollector._severity_label("unknown") == "中危"

    # ── 采集（Mock） ──────────────────────────

    @patch("httpx.Client.get")
    def test_collect_all_empty(self, mock_get):
        mock_get.return_value = MagicMock(status_code=200, json=lambda: {"vulnerabilities": []})
        result = self.collector.collect_all()
        assert isinstance(result, list)

    @patch("httpx.Client.get")
    def test_nvd_fetch(self, mock_get):
        mock_get.return_value = MagicMock(status_code=200, json=lambda: {
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-9999",
                    "descriptions": [
                        {"lang": "en", "value": "Test vulnerability description"},
                    ],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {
                                "baseSeverity": "CRITICAL",
                                "baseScore": 9.8,
                            },
                        }],
                    },
                    "published": "2024-06-01T00:00:00",
                    "lastModified": "2024-06-01T00:00:00",
                },
            }],
        })
        result = self.collector.collect_all()
        assert len(result) >= 1
        vuln = result[0]
        assert vuln["id"] == "CVE-2024-9999"
        assert vuln["severity"] == "critical"

    # ── 匹配组件 ──────────────────────────────

    def test_match_components(self):
        vulns = [{
            "id": "CVE-2024-TEST",
            "summary": "Test vuln",
            "severity": "high",
            "affected_packages": [{
                "name": "log4j-core",
                "versions": ["2.14.0", "2.14.1"],
                "ranges": [{"type": "ecosystem", "introduced": "2.0.0", "fixed": "2.17.0"}],
            }],
        }]
        components = [
            {"name": "log4j-core", "version": "2.14.1", "project_id": "p1", "scan_id": "s1"},
            {"name": "react", "version": "18.0.0", "project_id": "p2", "scan_id": "s2"},
        ]
        matches = self.collector.match_components(vulns, components)
        assert len(matches) == 1
        assert matches[0]["component"]["name"] == "log4j-core"

    # ── 生成风险发现 ──────────────────────────

    def test_generate_findings(self):
        matches = [{
            "vulnerability": {
                "id": "CVE-2024-TEST",
                "summary": "Test RCE",
                "severity": "critical",
                "source": "nvd",
            },
            "component": {
                "name": "log4j-core",
                "version": "2.14.1",
                "project_id": "p1",
                "project_name": "spring-app",
                "scan_id": "s1",
            },
        }]
        findings = self.collector.generate_findings(matches)
        assert len(findings) == 1
        assert findings[0]["title"] == "Test RCE"
        assert findings[0]["severity_raw"] == "critical"
        assert findings[0]["status"] == "待确认"
        assert findings[0]["extra_data"]["intel_source"] == "nvd"

    def test_generate_findings_dedup(self):
        """相同漏洞+组件不重复生成。"""
        match = {
            "vulnerability": {"id": "CVE-2024-TEST", "summary": "Test", "severity": "high", "source": "nvd"},
            "component": {"name": "comp-a", "version": "1.0", "project_id": "p1", "scan_id": "s1"},
        }
        findings = self.collector.generate_findings([match, match])
        assert len(findings) == 1

    # ── OSV 查询 ──────────────────────────────

    @patch("httpx.Client.post")
    def test_query_osv(self, mock_post):
        mock_post.return_value = MagicMock(status_code=200, json=lambda: {
            "vulns": [{
                "id": "OSV-2024-001",
                "summary": "OSV test vuln",
                "details": "Details",
                "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                "affected": [{
                    "package": {"name": "lodash"},
                    "ranges": [{"events": [{"fixed": "4.17.21"}]}],
                }],
            }],
        })
        results = self.collector.query_osv("lodash", "4.17.20", "npm")
        assert len(results) >= 1
        assert results[0]["id"] == "OSV-2024-001"


class TestIntelState:
    """情报状态管理测试。"""

    def test_default_state(self):
        state = get_intel_state()
        assert "last_collect_time" in state
        assert "last_vuln_ids" in state

    def test_save_and_load(self):
        state = {"last_collect_time": "2024-06-01T00:00:00", "last_vuln_ids": ["CVE-001"]}
        save_intel_state(state)
        loaded = get_intel_state()
        assert loaded["last_collect_time"] == "2024-06-01T00:00:00"
        assert "CVE-001" in loaded["last_vuln_ids"]


class TestIntelCycle:
    """完整采集周期测试。"""

    @patch("opensca_scanner.core.intel.intel_collector.IntelCollector.push_notifications")
    @patch("opensca_scanner.core.intel.intel_collector.IntelCollector.collect_all")
    def test_run_cycle_empty(self, mock_collect, mock_push):
        mock_collect.return_value = []
        result = run_intel_cycle([])
        assert result["new_vulns"] == 0
