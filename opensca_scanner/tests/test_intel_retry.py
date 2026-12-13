"""重试助手的行为测试：只对网络异常重试，不对 HTTP 状态码重试。"""

from unittest.mock import MagicMock

import pytest

from opensca_scanner.core.intel.intel_collector import _get_with_retry


class TestGetWithRetry:
    def test_success_first_attempt(self):
        client = MagicMock()
        sentinel = object()
        client.get.return_value = sentinel
        assert _get_with_retry(client, "https://x", attempts=2) is sentinel
        assert client.get.call_count == 1

    def test_retries_on_network_error_then_succeeds(self):
        client = MagicMock()
        sentinel = object()
        client.get.side_effect = [OSError("handshake timed out"), sentinel]
        assert _get_with_retry(client, "https://x", attempts=2,
                               backoff_seconds=0) is sentinel
        assert client.get.call_count == 2

    def test_raises_after_exhausting_attempts(self):
        client = MagicMock()
        client.get.side_effect = OSError("timeout")
        with pytest.raises(OSError):
            _get_with_retry(client, "https://x", attempts=2, backoff_seconds=0)
        assert client.get.call_count == 2

    def test_http_error_response_is_returned_not_retried(self):
        # 429/5xx 由调用方按状态码处理：重试只会加重限流
        client = MagicMock()
        resp = MagicMock()
        resp.status_code = 429
        client.get.return_value = resp
        result = _get_with_retry(client, "https://x", attempts=3)
        assert result.status_code == 429
        assert client.get.call_count == 1
