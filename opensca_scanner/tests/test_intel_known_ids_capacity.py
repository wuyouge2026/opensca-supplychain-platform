"""已知集合容量可配置 + 状态接口瘦身的回归测试。"""

import datetime
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from opensca_scanner.core.intel import intel_collector as mod
from opensca_scanner.core.intel.intel_collector import (
    KNOWN_IDS_LIMIT_DEFAULT,
    KNOWN_IDS_LIMIT_MIN,
    STATE_IDS_PREVIEW,
    intel_state_view,
    known_ids_limit,
)


class TestKnownIdsLimit:
    def test_default_when_unset(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENSCA_INTEL_KNOWN_IDS_LIMIT", None)
            assert known_ids_limit() == KNOWN_IDS_LIMIT_DEFAULT

    def test_env_override(self):
        with patch.dict(os.environ, {"OPENSCA_INTEL_KNOWN_IDS_LIMIT": "200000"}):
            assert known_ids_limit() == 200000

    def test_invalid_falls_back_to_default(self):
        with patch.dict(os.environ, {"OPENSCA_INTEL_KNOWN_IDS_LIMIT": "abc"}):
            assert known_ids_limit() == KNOWN_IDS_LIMIT_DEFAULT

    def test_too_small_is_clamped(self):
        # 上限设成 10 会导致每轮把已知集合清空 → 全部漏洞都被当成新增，必须兜住
        with patch.dict(os.environ, {"OPENSCA_INTEL_KNOWN_IDS_LIMIT": "10"}):
            assert known_ids_limit() == KNOWN_IDS_LIMIT_MIN


class TestStateView:
    """对外视图不回传整份 id 列表。"""

    def test_large_state_response_is_truncated(self):
        big = [f"id-{i}" for i in range(5000)]
        state = {"last_collect_time": "2026-12-13T00:00:00Z", "last_vuln_ids": big}
        with patch.object(mod, "get_intel_state", return_value=state):
            view = intel_state_view()
        # 业务字段
        assert view["known_ids_count"] == 5000
        assert view["known_ids_limit"] == KNOWN_IDS_LIMIT_DEFAULT
        # id 只回最近 100 个（排查用），响应体不会膨胀
        assert len(view["last_vuln_ids"]) == STATE_IDS_PREVIEW
        assert view["last_vuln_ids"][-1] == "id-4999"

    def test_empty_state(self):
        with patch.object(mod, "get_intel_state", return_value={"last_vuln_ids": []}):
            view = intel_state_view()
        assert view["known_ids_count"] == 0
        assert view["last_vuln_ids"] == []


class TestCompactSerialization:
    def test_saved_json_has_no_indent(self, tmp_path):
        state_file = tmp_path / "state.json"
        state = {"last_collect_time": "x", "last_vuln_ids": ["a", "b"]}
        with patch.object(mod, "INTEL_STATE_DIR", tmp_path):
            mod.save_intel_state(state)
        raw = state_file.read_text()
        assert raw == json.dumps(state, ensure_ascii=False, separators=(",", ":"))
        assert "\n" not in raw


class TestCapacityRespectedInCycle:
    """容量放大后，截断按配置生效。"""

    def _run(self, state, collected):
        collector = MagicMock()
        collector.collect_all.return_value = collected
        collector.match_components.return_value = []
        collector.generate_findings.return_value = []
        collector.push_notifications.return_value = {"sent": 0}
        saved = {}
        with patch.object(mod, "IntelCollector", return_value=collector), \
                patch.object(mod, "get_intel_state", return_value=state), \
                patch.object(mod, "save_intel_state",
                             side_effect=lambda s: saved.update(s)):
            mod.run_intel_cycle([])
        return saved

    def test_keeps_more_than_2000_when_limit_raised(self):
        existing = [f"id-{i}" for i in range(2500)]
        state = {"last_collect_time": None, "last_vuln_ids": existing}
        with patch.dict(os.environ, {"OPENSCA_INTEL_KNOWN_IDS_LIMIT": "50000"}):
            saved = self._run(state, [{"id": "id-new"}])
        # 关键：不再被 2000 截断
        assert len(saved["last_vuln_ids"]) == 2501
        assert saved["last_vuln_ids"][-1] == "id-new"
