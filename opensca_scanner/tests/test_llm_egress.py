"""LLM 外发出口门禁测试（对应问题清单第 9 项）。

历史缺陷：只要填了 LLM Endpoint + API Key，CVE 描述 / 代码片段就会被无条件
发到第三方端点——本地既没有出口白名单，也没有关掉它的办法。涉密或内网交付
场景下这是数据出境问题，不是功能开关。

修复后的不变式：
1. 默认（allowlist + 空白名单）= **全拒**；
2. 放行只认 ``OPENSCA_ALLOWED_OUTBOUND_HOSTS``，或显式 ``OPENSCA_LLM_EGRESS=allow``；
3. 被拒时各调用链降级并**如实上报原因**（不是静默跳过，也不是假装没风险）。
"""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from opensca_scanner.core import llm_egress

ENDPOINT = "https://api.deepseek.com/v1/chat/completions"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("OPENSCA_LLM_EGRESS", raising=False)
    monkeypatch.delenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", raising=False)


class TestDecision:
    def test_default_mode_is_allowlist(self):
        assert llm_egress.llm_egress_mode() == "allowlist"

    def test_empty_allowlist_denies_by_default(self):
        """部署方什么都没配置时，不得外发。"""
        allowed, reason = llm_egress.egress_decision(ENDPOINT)
        assert allowed is False
        assert "默认拒绝" in reason
        assert "OPENSCA_ALLOWED_OUTBOUND_HOSTS" in reason  # 必须给出可操作提示

    def test_allowlisted_host_passes(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "api.deepseek.com")
        allowed, reason = llm_egress.egress_decision(ENDPOINT)
        assert allowed is True
        assert "api.deepseek.com" in reason

    def test_host_matching_is_case_insensitive(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "API.DeepSeek.com")
        assert llm_egress.egress_decision(ENDPOINT)[0] is True

    def test_non_allowlisted_host_denied_even_with_others_listed(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "spring-api,gitlab.local")
        allowed, reason = llm_egress.egress_decision(ENDPOINT)
        assert allowed is False
        assert "api.deepseek.com" in reason

    def test_deny_mode_blocks_everything(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_LLM_EGRESS", "deny")
        monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "api.deepseek.com")
        allowed, reason = llm_egress.egress_decision(ENDPOINT)
        assert allowed is False
        assert "deny" in reason

    def test_allow_mode_permits_any_host(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_LLM_EGRESS", "allow")
        assert llm_egress.egress_decision("https://llm.internal.example/v1")[0] is True

    def test_unparsable_endpoint_denied(self):
        allowed, reason = llm_egress.egress_decision("not-a-url")
        assert allowed is False
        assert "主机名" in reason

    def test_invalid_mode_falls_back_to_allowlist(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_LLM_EGRESS", "banana")
        assert llm_egress.llm_egress_mode() == "allowlist"
        assert llm_egress.egress_decision(ENDPOINT)[0] is False

    def test_assert_raises_when_blocked(self):
        with pytest.raises(llm_egress.LlmEgressError):
            llm_egress.assert_egress_allowed(ENDPOINT)

    def test_assert_silent_when_allowed(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "api.deepseek.com")
        llm_egress.assert_egress_allowed(ENDPOINT)  # 不抛即通过

    def test_describe_has_no_secret(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "api.deepseek.com")
        desc = llm_egress.describe()
        assert desc["mode"] == "allowlist"
        assert "api.deepseek.com" in desc["allowlist"]
        assert "key" not in str(desc).lower()


class TestCallSitesDegradeHonestly:
    """每条外发链路被拦时都要降级 + 带上原因。"""

    def test_version_extractor_reports_blocked(self, monkeypatch, tmp_path):
        from opensca_scanner.core.nlp.llm_extractor import LLMExtractor

        def _boom(*a, **k):
            raise AssertionError("出口被拦时不得发起网络请求")

        monkeypatch.setattr("requests.post", _boom)
        extractor = LLMExtractor(
            api_key="sk-test", cache_path=str(tmp_path / "llm_cache.sqlite")
        )
        result = extractor.extract("Apache Log4j2 2.0-beta9 through 2.15.0 is vulnerable")
        assert result["affected_ranges"] == []
        assert "出口未放行" in result["error"]

    def test_fix_suggestion_falls_back_with_reason(self, monkeypatch):
        from opensca_scanner.core.nlp.fix_suggestion import FixSuggestionGenerator

        def _boom(*a, **k):
            raise AssertionError("出口被拦时不得发起网络请求")

        monkeypatch.setattr("requests.post", _boom)
        gen = FixSuggestionGenerator(api_key="sk-test")
        result = gen.generate(
            vulnerability_id="CVE-2021-44228",
            vulnerability_name="Log4j RCE",
            severity="critical",
            component_name="log4j-core",
            component_version="2.14.1",
        )
        assert result["source"] == "fallback"
        assert "出口未放行" in result.get("egress_blocked", "")

    def test_depreach_llm_analysis_reports_blocked(self, monkeypatch):
        from opensca_scanner.core.engines.depreach_engine import DepReachEngine

        def _boom(*a, **k):
            raise AssertionError("出口被拦时不得发起网络请求")

        monkeypatch.setattr("requests.post", _boom)
        fake_self = SimpleNamespace(
            enable_llm=True,
            llm_api_key="sk-test",
            llm_endpoint=ENDPOINT,
            llm_model="deepseek-chat",
        )
        result = DepReachEngine._llm_reachability_analysis(
            fake_self, {"id": "CVE-2021-44228", "severity": "critical"}
        )
        assert result["llm_analyzed"] is False
        assert "出口未放行" in result["reason"]

    def test_copilot_gateway_returns_503(self, monkeypatch):
        from opensca_scanner.service import llm_gateway

        monkeypatch.setattr(
            llm_gateway,
            "llm_settings",
            lambda: {
                "enabled": True,
                "endpoint": ENDPOINT,
                "api_key": "sk-test",
                "model": "deepseek-chat",
                "temperature": 0.3,
                "timeout": 5,
            },
        )
        monkeypatch.setattr(llm_gateway, "llm_configured", lambda s: True)

        with pytest.raises(HTTPException) as exc:
            llm_gateway.call_chat_completion(
                [{"role": "user", "content": "hello"}], actor="tester", log_label="Copilot"
            )
        assert exc.value.status_code == 503
        assert "出口未放行" in exc.value.detail
