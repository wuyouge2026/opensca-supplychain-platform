"""测试 LLM 辅助版本范围提取器。"""

import json
import os
import sqlite3
import tempfile
from unittest.mock import MagicMock, patch

import pytest
import requests

from opensca_scanner.core.nlp.llm_extractor import LLMExtractor


@pytest.fixture(autouse=True)
def _allow_llm_egress(monkeypatch):
    """本文件测的是 LLM 调用本身（requests 都打了桩）。

    出口门禁（问题清单第 9 项）默认拒绝全部外发，这里显式放行默认端点；
    门禁自身的拒绝行为由 tests/test_llm_egress.py 覆盖。
    """
    monkeypatch.setenv("OPENSCA_ALLOWED_OUTBOUND_HOSTS", "api.deepseek.com")


@pytest.fixture
def llm_extractor():
    """创建带临时缓存的 LLM 提取器（无 API key）。"""
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as f:
        cache_path = f.name
    extractor = LLMExtractor(
        api_key="",
        cache_path=cache_path,
        max_retries=1,
    )
    yield extractor
    extractor.close()
    if os.path.exists(cache_path):
        os.unlink(cache_path)


@pytest.fixture
def llm_extractor_with_key():
    """创建带模拟 API key 的 LLM 提取器。"""
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as f:
        cache_path = f.name
    extractor = LLMExtractor(
        api_key="sk-test-key",
        cache_path=cache_path,
        max_retries=1,
    )
    yield extractor
    extractor.close()
    if os.path.exists(cache_path):
        os.unlink(cache_path)


@pytest.fixture
def temp_cache_path():
    """创建临时缓存路径。"""
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as f:
        cache_path = f.name
    yield cache_path
    if os.path.exists(cache_path):
        os.unlink(cache_path)


class TestLLMExtractorInit:
    """测试初始化。"""

    def test_default_cache_path(self, temp_cache_path):
        extractor = LLMExtractor(api_key="", cache_path=temp_cache_path)
        assert extractor._cache_conn is not None
        extractor.close()

    def test_api_key_from_env(self, monkeypatch, temp_cache_path):
        monkeypatch.setenv("LLM_API_KEY", "sk-env-key")
        extractor = LLMExtractor(cache_path=temp_cache_path)
        assert extractor.api_key == "sk-env-key"
        extractor.close()

    def test_cache_table_created(self, temp_cache_path):
        extractor = LLMExtractor(api_key="", cache_path=temp_cache_path)
        cursor = extractor._cache_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='llm_cache'"
        )
        assert cursor.fetchone() is not None
        extractor.close()

    def test_explicit_api_key(self, temp_cache_path):
        extractor = LLMExtractor(api_key="sk-explicit", cache_path=temp_cache_path)
        assert extractor.api_key == "sk-explicit"
        extractor.close()


class TestLLMExtractor:
    """测试核心功能。"""

    def test_extract_no_api_key(self, llm_extractor):
        result = llm_extractor.extract("Test CVE description")
        assert result["source"] == "llm"
        assert "error" in result
        assert result["affected_ranges"] == []

    def test_caching(self, llm_extractor_with_key):
        """测试 LLM 调用结果被缓存。"""
        description = "lodash before 4.17.21 has a prototype pollution vulnerability"

        with patch.object(llm_extractor_with_key, "_call_llm", return_value={
            "affected_ranges": [{"start": "0.0.0", "end": "4.17.20"}],
            "fixed_versions": ["4.17.21"],
        }) as mock_call:
            # 第一次调用
            result1 = llm_extractor_with_key.extract(description)
            assert mock_call.call_count == 1

            # 第二次调用（命中缓存）
            result2 = llm_extractor_with_key.extract(description)
            assert mock_call.call_count == 1  # 没有额外调用

            assert result1 == result2

    def test_cache_invalid_json(self, llm_extractor_with_key):
        """缓存中存储了无效 JSON 时应重新调用。"""
        description = "test cache invalid"
        query_hash = __import__("hashlib").md5(description.encode()).hexdigest()

        # 向缓存中写入无效 JSON
        llm_extractor_with_key._cache_conn.execute(
            "INSERT OR REPLACE INTO llm_cache (query_hash, response) VALUES (?, ?)",
            (query_hash, "{invalid json}"),
        )
        llm_extractor_with_key._cache_conn.commit()

        with patch.object(llm_extractor_with_key, "_call_llm", return_value={
            "affected_ranges": [],
            "fixed_versions": [],
        }) as mock_call:
            llm_extractor_with_key.extract(description)
            assert mock_call.call_count == 1

    @patch("opensca_scanner.core.nlp.llm_extractor.requests.post")
    def test_call_llm_success(self, mock_post, llm_extractor_with_key):
        """测试 LLM 调用成功。"""
        mock_response = MagicMock()
        content_json = json.dumps({
            "affected_ranges": [{"start": "1.0.0", "end": "1.2.3"}],
            "fixed_versions": ["1.2.4"],
        })
        mock_response.json.return_value = {
            "choices": [{"message": {"content": content_json}}]
        }
        mock_post.return_value = mock_response

        result = llm_extractor_with_key._call_llm("express before 1.2.4 vulnerability")
        assert result is not None
        assert result["affected_ranges"][0]["start"] == "1.0.0"
        assert "1.2.4" in result["fixed_versions"]

    @patch("opensca_scanner.core.nlp.llm_extractor.requests.post")
    def test_call_llm_json_in_text(self, mock_post, llm_extractor_with_key):
        """测试 LLM 返回文本中包含 JSON 块的情况。"""
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "choices": [{"message": {
                "content": 'Here is the result:\n```json\n{"affected_ranges": [{"start": "2.0.0", "end": "2.3.4"}]}\n```'
            }}]
        }
        mock_post.return_value = mock_response

        result = llm_extractor_with_key._call_llm("test")
        assert result is not None
        assert result["affected_ranges"][0]["start"] == "2.0.0"

    @patch("opensca_scanner.core.nlp.llm_extractor.requests.post")
    def test_call_llm_failure(self, mock_post, llm_extractor_with_key):
        """测试 API 调用失败。"""
        mock_post.side_effect = requests.exceptions.ConnectionError("Connection failed")

        with pytest.raises(requests.exceptions.ConnectionError):
            llm_extractor_with_key._call_llm("test")

    @patch("opensca_scanner.core.nlp.llm_extractor.requests.post")
    def test_extract_with_valid_api(self, mock_post, llm_extractor_with_key):
        """完整的 extract 流程。"""
        mock_response = MagicMock()
        content_json = json.dumps({
            "affected_ranges": [{"start": "0.0.0", "end": "4.17.20"}],
            "fixed_versions": ["4.17.21"],
        })
        mock_response.json.return_value = {
            "choices": [{"message": {"content": content_json}}]
        }
        mock_post.return_value = mock_response

        result = llm_extractor_with_key.extract("lodash before 4.17.21 has a vulnerability")
        assert result["source"] == "llm"
        assert len(result["affected_ranges"]) > 0
        assert result["affected_ranges"][0]["end"] == "4.17.20"

    def test_extract_max_retries(self, llm_extractor_with_key):
        """达到最大重试次数后返回错误。"""
        with patch.object(llm_extractor_with_key, "_call_llm", side_effect=Exception("API error")):
            result = llm_extractor_with_key.extract("test")
            assert "error" in result
            assert result["affected_ranges"] == []

    def test_context_manager(self, temp_cache_path):
        with LLMExtractor(api_key="", cache_path=temp_cache_path) as extractor:
            assert extractor._cache_conn is not None
        # 退出时连接应关闭
        with pytest.raises(sqlite3.ProgrammingError):
            extractor._cache_conn.execute("SELECT 1")

    def test_prompt_format(self):
        """验证 prompt 模板格式正确。"""
        from opensca_scanner.core.nlp.llm_extractor import VERSION_EXTRACT_PROMPT
        formatted = VERSION_EXTRACT_PROMPT.format(description="test cve")
        assert "test cve" in formatted
        assert "JSON" in formatted
