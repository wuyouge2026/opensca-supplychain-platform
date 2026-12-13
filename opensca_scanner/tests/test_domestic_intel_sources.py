"""国内漏洞情报源（CNNVD / CNVD，2026-12-13）单元测试。

锁四条契约：
1. 未配置数据接口 URL 时源**不启用**（不刷失败日志、不假装采到了）；
2. 配置后启用，并能解析常见的响应包裹外形；
3. 中文等级表述映射到内部四级（超危/高危/中危/低危）；
4. **缺受影响组件时不生成 affected_packages** —— 只入库情报，不参与组件匹配，
   避免国内库"受影响产品"描述模糊导致假阳性。
"""

import os
from unittest.mock import MagicMock, patch

from opensca_scanner.core.intel.intel_collector import (
    VULN_SOURCES,
    IntelCollector,
    source_enabled,
    sources_status,
)


class TestSourceEnabled:
    """启用判定：静态开关 OR 配置了 URL。"""

    def test_cnnvd_disabled_without_url(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CNNVD_API_URL", None)
            assert source_enabled("cnnvd") is False

    def test_cnnvd_enabled_after_url_configured(self):
        with patch.dict(os.environ, {"CNNVD_API_URL": "https://intel.example/api/cnnvd"}):
            assert source_enabled("cnnvd") is True

    def test_cnvd_enabled_after_url_configured(self):
        with patch.dict(os.environ, {"CNVD_API_URL": "https://intel.example/api/cnvd"}):
            assert source_enabled("cnvd") is True

    def test_blank_url_does_not_enable(self):
        # 空串/空白不该被当成"已配置"，否则每轮采集都刷一条请求失败日志
        with patch.dict(os.environ, {"CNNVD_API_URL": "   "}):
            assert source_enabled("cnnvd") is False

    def test_public_sources_stay_enabled(self):
        assert source_enabled("nvd") is True
        assert source_enabled("github") is True


class TestSourcesStatus:
    """源状态清单（界面据此显示 在跑/未配置）。"""

    def test_lists_all_seven_sources(self):
        status = sources_status()
        ids = [item["id"] for item in status]
        assert ids == ["nvd", "github", "osv", "epss", "kev", "cnnvd", "cnvd"]

    def test_domestic_sources_report_unconfigured(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CNNVD_API_URL", None)
            by_id = {item["id"]: item for item in sources_status()}
            assert by_id["cnnvd"]["enabled"] is False
            assert by_id["cnnvd"]["configured"] is False
            # 提示文案必须说清楚「怎么启用」，否则用户不知道该怎么办
            assert "CNNVD_API_URL" in by_id["cnnvd"]["note"]

    def test_domestic_source_reports_configured(self):
        with patch.dict(os.environ, {"CNNVD_API_URL": "https://intel.example/api"}):
            by_id = {item["id"]: item for item in sources_status()}
            assert by_id["cnnvd"]["enabled"] is True
            assert by_id["cnnvd"]["configured"] is True


class TestDomesticNormalize:
    """国内源字段映射。"""

    def setup_method(self):
        self.collector = IntelCollector()

    def test_severity_cn_mapping(self):
        cases = {
            "超危": "critical",
            "严重": "critical",
            "高危": "high",
            "中危": "medium",
            "低危": "low",
            "信息": "info",
            "HIGH": "high",
            "unknown-level": "medium",
            "": "medium",
        }
        for raw, expected in cases.items():
            result = self.collector._normalize_domestic({"id": "1", "level": raw}, "cnnvd")
            assert result["severity"] == expected, f"{raw!r} → {result['severity']}"

    def test_numeric_id_gets_source_prefix(self):
        # 纯数字 id 必须前缀化：不同源之间按 id 去重，裸数字会互相覆盖
        result = self.collector._normalize_domestic({"id": "12345"}, "cnnvd")
        assert result["id"] == "CNNVD-12345"

    def test_cve_id_kept_as_is(self):
        result = self.collector._normalize_domestic({"cve_id": "CVE-2021-44228"}, "cnnvd")
        assert result["id"] == "CVE-2021-44228"

    def test_native_number_kept_as_is(self):
        result = self.collector._normalize_domestic({"vulnId": "CNVD-2026-0001"}, "cnvd")
        assert result["id"] == "CNVD-2026-0001"

    def test_chinese_field_names_supported(self):
        item = {
            "漏洞编号": "CNNVD-202601-0001",
            "漏洞名称": "某某组件存在远程代码执行漏洞",
            "漏洞描述": "攻击者可构造恶意请求实现任意代码执行。",
            "危害等级": "高危",
            "发布时间": "2026-01-02",
        }
        result = self.collector._normalize_domestic(item, "cnnvd")
        assert result["id"] == "CNNVD-202601-0001"
        assert result["name"].startswith("某某组件")
        assert result["severity"] == "high"
        assert result["published"] == "2026-01-02"

    def test_missing_products_yields_no_packages(self):
        # 关键：缺受影响组件 → 不参与匹配 → 不生成风险发现（宁可少报不造假的）
        result = self.collector._normalize_domestic(
            {"id": "1", "name": "某漏洞", "description": "描述"}, "cnnvd")
        assert result["affected_packages"] == []

    def test_products_string_converted_to_package_candidates(self):
        result = self.collector._normalize_domestic(
            {"id": "1", "name": "x", "affected_products": "Apache Log4j"}, "cnnvd")
        names = [pkg["name"] for pkg in result["affected_packages"]]
        assert "log4j" in names
        # 版本范围留空 → 匹配时不会误判命中
        assert all(pkg["versions"] == [] and pkg["ranges"] == []
                   for pkg in result["affected_packages"])

    def test_version_like_tokens_skipped(self):
        result = self.collector._normalize_domestic(
            {"id": "1", "affected_products": "2.17.0, 3.x"}, "cnnvd")
        assert result["affected_packages"] == []


class TestFetchDomestic:
    """HTTP 拉取与响应外形兼容。"""

    def setup_method(self):
        self.collector = IntelCollector()

    def test_no_url_returns_empty_without_request(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CNNVD_API_URL", None)
            with patch.object(self.collector._http_client, "get") as get:
                assert self.collector._fetch_domestic("cnnvd") == []
                get.assert_not_called()

    def _response(self, payload, status=200):
        resp = MagicMock()
        resp.status_code = status
        resp.json.return_value = payload
        return resp

    def test_bare_array_payload(self):
        payload = [{"id": "1", "name": "a", "level": "高危"}]
        with patch.dict(os.environ, {"CNNVD_API_URL": "https://x/api"}):
            with patch.object(self.collector._http_client, "get",
                              return_value=self._response(payload)):
                result = self.collector._fetch_domestic("cnnvd")
        assert len(result) == 1
        assert result[0]["severity"] == "high"

    def test_wrapped_data_payload(self):
        payload = {"data": [{"id": "2", "name": "b"}]}
        with patch.dict(os.environ, {"CNVD_API_URL": "https://x/api"}):
            with patch.object(self.collector._http_client, "get",
                              return_value=self._response(payload)):
                result = self.collector._fetch_domestic("cnvd")
        assert len(result) == 1
        assert result[0]["id"] == "CNVD-2"

    def test_nested_data_list_payload(self):
        payload = {"data": {"list": [{"id": "3"}]}}
        with patch.dict(os.environ, {"CNNVD_API_URL": "https://x/api"}):
            with patch.object(self.collector._http_client, "get",
                              return_value=self._response(payload)):
                assert len(self.collector._fetch_domestic("cnnvd")) == 1

    def test_non_200_returns_empty(self):
        with patch.dict(os.environ, {"CNNVD_API_URL": "https://x/api"}):
            with patch.object(self.collector._http_client, "get",
                              return_value=self._response({}, status=401)):
                assert self.collector._fetch_domestic("cnnvd") == []

    def test_bearer_token_sent_when_configured(self):
        with patch.dict(os.environ, {"CNNVD_API_URL": "https://x/api",
                                     "CNNVD_API_TOKEN": "secret-token"}):
            get = patch.object(self.collector._http_client, "get",
                               return_value=self._response([])).start()
            try:
                self.collector._fetch_domestic("cnnvd")
            finally:
                patch.stopall()
        headers = get.call_args.kwargs["headers"]
        assert headers["Authorization"] == "Bearer secret-token"

    def test_items_without_id_are_dropped(self):
        payload = [{"name": "无编号"}, {"id": "9", "name": "有编号"}]
        with patch.dict(os.environ, {"CNNVD_API_URL": "https://x/api"}):
            with patch.object(self.collector._http_client, "get",
                              return_value=self._response(payload)):
                result = self.collector._fetch_domestic("cnnvd")
        assert len(result) == 1
        assert result[0]["id"] == "CNNVD-9"


class TestVulnSourcesRegistry:
    """注册表完整性（新增源必须带启用说明）。"""

    def test_domestic_entries_documented(self):
        for key in ("cnnvd", "cnvd"):
            source = VULN_SOURCES[key]
            assert source["url_env"]
            assert source["enabled"] is False
            assert source["note"]
