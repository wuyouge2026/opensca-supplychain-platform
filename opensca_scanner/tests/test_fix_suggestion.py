"""AI 修复建议生成单元测试。"""

import json
from unittest.mock import MagicMock, patch

import pytest

from opensca_scanner.core.nlp.fix_suggestion import (
    FixSuggestionGenerator,
    _detect_language_from_component,
    _generate_upgrade_snippet,
    create_fix_generator,
)


@pytest.fixture(autouse=True)
def _allow_llm_egress(monkeypatch):
    """本文件测的是修复建议生成（requests 已打桩）。

    出口门禁（问题清单第 9 项）默认拒绝全部外发，这里显式放行默认端点；
    门禁自身的拒绝路径由 tests/test_llm_egress.py 覆盖。
    """
    monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "api.deepseek.com")


class TestFixSuggestionFallback:
    """测试回退方案（无 API key 时自动使用）。"""

    def setup_method(self):
        self.generator = FixSuggestionGenerator(api_key="")

    def test_generate_without_api_key(self):
        """无 API key 时使用回退方案。"""
        result = self.generator.generate(
            vulnerability_name="Log4j RCE",
            severity="critical",
            description="Remote code execution in Log4j",
            component_name="log4j-core",
            component_version="2.14.1",
            fixed_version="2.17.0",
        )

        assert result["source"] == "fallback"
        assert len(result["steps"]) >= 2
        assert "summary" in result
        assert "code_example" in result

    def test_fallback_includes_upgrade_step(self):
        """回退方案应包含版本升级步骤。"""
        result = self.generator.generate(
            vulnerability_name="Test Vuln",
            component_name="lodash",
            component_version="4.17.20",
            fixed_version="4.17.21",
        )

        steps_text = " ".join(result["steps"])
        assert "lodash" in steps_text
        assert "4.17.21" in steps_text or "4.17.20" in steps_text

    def test_fallback_code_example(self):
        """回退方案应生成代码示例。"""
        result = self.generator.generate(
            component_name="react",
            component_version="17.0.0",
            fixed_version="18.0.0",
        )

        code = result.get("code_example", {})
        assert "language" in code
        assert "after" in code

    def test_generate_with_full_details(self):
        """完整参数应生成更详细的建议。"""
        result = self.generator.generate(
            vulnerability_id="CVE-2024-1234",
            vulnerability_name="Remote Code Execution",
            severity="critical",
            description="A critical RCE vulnerability in the component",
            recommendation="Upgrade to the latest version",
            component_name="log4j-core",
            component_version="2.14.1",
            fixed_version="2.17.0",
            cwe_id="CWE-502",
        )

        assert result["source"] == "fallback"
        assert len(result["steps"]) >= 3


class TestFixSuggestionLLM:
    """测试 LLM 模式。"""

    def setup_method(self):
        self.generator = FixSuggestionGenerator(api_key="test-key")

    @patch("requests.post")
    def test_llm_success(self, mock_post):
        """LLM 调用成功应返回解析后的 JSON。"""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps({
                            "summary": "升级 Log4j 到 2.17.0",
                            "steps": ["升级依赖", "重新构建"],
                            "code_example": {"language": "java", "before": "", "after": "// fixed"},
                            "references": ["https://example.com"],
                        })
                    }
                }
            ]
        }
        mock_post.return_value = mock_response

        result = self.generator.generate(
            vulnerability_name="Log4j RCE",
            component_name="log4j-core",
            component_version="2.14.1",
            fixed_version="2.17.0",
        )

        assert result["source"] == "llm"
        assert "升级" in result["summary"]

    @patch("requests.post")
    def test_llm_api_error_fallback(self, mock_post):
        """LLM API 错误应回退到规则模板。"""
        mock_post.return_value = MagicMock(status_code=401, text="Unauthorized")

        result = self.generator.generate(
            vulnerability_name="Test",
            component_name="test-lib",
            fixed_version="2.0",
        )

        assert result["source"] == "fallback"

    @patch("requests.post")
    def test_llm_timeout_fallback(self, mock_post):
        """LLM 超时应回退到规则模板。"""
        mock_post.side_effect = __import__("requests").Timeout("Timeout")

        result = self.generator.generate(
            vulnerability_name="Test",
            component_name="test-lib",
            fixed_version="2.0",
        )

        assert result["source"] == "fallback"


class TestHelperFunctions:
    """辅助函数测试。"""

    def test_detect_language_python(self):
        assert _detect_language_from_component("django") == "python"
        assert _detect_language_from_component("flask-restful") == "python"

    def test_detect_language_javascript(self):
        assert _detect_language_from_component("react") == "javascript"
        assert _detect_language_from_component("lodash") == "javascript"

    def test_detect_language_java(self):
        assert _detect_language_from_component("spring-boot") == "java"
        assert _detect_language_from_component("log4j-core") == "java"

    def test_detect_language_go(self):
        assert _detect_language_from_component("golang.org/x/net") == "go"

    def test_generate_upgrade_snippet_python(self):
        snippet = _generate_upgrade_snippet("requests", "2.28.0", "2.31.0", "python")
        assert "requests" in snippet
        assert "2.31.0" in snippet

    def test_generate_upgrade_snippet_javascript(self):
        snippet = _generate_upgrade_snippet("lodash", "4.17.20", "4.17.21", "javascript")
        assert "lodash" in snippet
        assert "4.17.21" in snippet

    def test_generate_upgrade_snippet_java(self):
        snippet = _generate_upgrade_snippet("log4j-core", "2.14.1", "2.17.0", "java")
        assert "log4j-core" in snippet

    def test_generate_upgrade_snippet_empty_name(self):
        snippet = _generate_upgrade_snippet("", "", "", "python")
        assert snippet == ""


class TestFixGeneratorFactory:
    """工厂函数测试。"""

    def test_create_fix_generator(self, monkeypatch):
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        gen = create_fix_generator()
        assert gen.api_key == "test-key"

    def test_create_fix_generator_no_key(self, monkeypatch):
        monkeypatch.delenv("LLM_API_KEY", raising=False)
        gen = create_fix_generator()
        assert gen.api_key == ""
