"""GitHub Advisory 采集缺陷的回归测试（2026-12-13）。

真实日志暴露的问题：
- `first_patched_version` 是字符串时崩溃（'str' object has no attribute 'get'）
- 范围字符串没解析 → introduced 空 → 永远匹配不上组件

同时锁 sources_status 的 role 语义（采集型 vs 查询/富化型）。
"""

import os
from unittest.mock import MagicMock, patch

from opensca_scanner.core.intel.intel_collector import (
    IntelCollector,
    parse_version_range,
    sources_status,
)


class TestParseVersionRange:
    """GitHub 范围字符串解析。"""

    def test_typical_range(self):
        assert parse_version_range(">= 1.41.0, < 1.48.0") == ("1.41.0", "1.48.0")

    def test_only_lower_bound(self):
        assert parse_version_range(">= 2.0.0") == ("2.0.0", "")

    def test_only_upper_bound(self):
        assert parse_version_range("< 3.1.4") == ("", "3.1.4")

    def test_inclusive_upper(self):
        assert parse_version_range(">= 1.0.0, <= 2.0.0") == ("1.0.0", "2.0.0")

    def test_empty_and_none(self):
        assert parse_version_range("") == ("", "")
        assert parse_version_range(None) == ("", "")

    def test_garbage_returns_empty(self):
        assert parse_version_range("all versions") == ("", "")


class TestGithubAdvisoryFetch:
    """GitHub 采集：两种 first_patched_version 外形都要能处理。"""

    def setup_method(self):
        self.collector = IntelCollector()

    def _resp(self, payload):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = payload
        return resp

    def _advisory(self, first_patched):
        return {
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "summary": "测试用 advisory",
            "description": "描述",
            "severity": "high",
            "published_at": "2026-12-01",
            "updated_at": "2026-12-02",
            "cvss": {"score": None},          # 真实响应里 score 可能是 null
            "cwes": [{"cwe_id": "CWE-346", "name": "Origin Validation Error"}],
            "vulnerabilities": [{
                "package": {"ecosystem": "npm", "name": "convex"},
                "vulnerable_version_range": ">= 1.41.0, < 1.48.0",
                "first_patched_version": first_patched,
            }],
        }

    def test_string_first_patched_version_does_not_crash(self):
        # 这是真实导致 'str' object has no attribute 'get' 的外形
        with patch.object(self.collector._http_client, "get",
                          return_value=self._resp([self._advisory("1.48.0")])):
            result = self.collector._fetch_github_advisory()
        assert len(result) == 1
        pkg = result[0]["affected_packages"][0]
        assert pkg["name"] == "convex"
        # fixed 必须回填，否则"升级到哪个版本"答不出来
        assert pkg["ranges"][0]["fixed"] == "1.48.0"

    def test_dict_first_patched_version_supported(self):
        with patch.object(self.collector._http_client, "get",
                          return_value=self._resp([self._advisory({"identifier": "1.49.0"})])):
            result = self.collector._fetch_github_advisory()
        assert result[0]["affected_packages"][0]["ranges"][0]["fixed"] == "1.48.0"

    def test_introduced_is_populated_for_matching(self):
        # 核心回归：introduced 为空会让 _check_version_in_range 直接跳过
        with patch.object(self.collector._http_client, "get",
                          return_value=self._resp([self._advisory("1.48.0")])):
            result = self.collector._fetch_github_advisory()
        introduced = result[0]["affected_packages"][0]["ranges"][0]["introduced"]
        assert introduced == "1.41.0"

    def test_result_actually_matches_vulnerable_version(self):
        # 端到端：采到的 advisory 能命中 1.45.0、不命中 1.50.0
        with patch.object(self.collector._http_client, "get",
                          return_value=self._resp([self._advisory("1.48.0")])):
            vulns = self.collector._fetch_github_advisory()
        matched = self.collector.match_components(
            vulns, [{"name": "convex", "version": "1.45.0"}])
        assert len(matched) == 1
        not_matched = self.collector.match_components(
            vulns, [{"name": "convex", "version": "1.50.0"}])
        assert len(not_matched) == 0

    def test_error_payload_does_not_crash(self):
        # 限流时 GitHub 返回 {"message": "..."}（dict 而非 list）
        with patch.object(self.collector._http_client, "get",
                          return_value=self._resp({"message": "API rate limit exceeded"})):
            assert self.collector._fetch_github_advisory() == []

    def test_cwes_as_strings_supported(self):
        adv = self._advisory("1.48.0")
        adv["cwes"] = ["CWE-79"]
        with patch.object(self.collector._http_client, "get",
                          return_value=self._resp([adv])):
            result = self.collector._fetch_github_advisory()
        assert result[0]["cwe_id"] == "CWE-79"


class TestSourcesRole:
    """源角色语义：采集型会新增条目，查询/富化型不会。"""

    def test_collect_sources_marked(self):
        by_id = {s["id"]: s for s in sources_status()}
        for key in ("nvd", "github", "cnnvd", "cnvd"):
            assert by_id[key]["role"] == "collect", key

    def test_query_and_enrich_sources_marked(self):
        by_id = {s["id"]: s for s in sources_status()}
        assert by_id["osv"]["role"] == "query"
        assert by_id["epss"]["role"] == "enrich"
        assert by_id["kev"]["role"] == "enrich"
