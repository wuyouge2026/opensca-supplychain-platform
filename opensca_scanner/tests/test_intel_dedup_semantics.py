"""情报条目"固定不变"三类缺陷的回归测试（2026-12-13）。

锁三件事：
1. GitHub 增量用 `updated` 而不是无效的 `since`；
2. `new_vulns` 只统计首次见到的漏洞、`last_vuln_ids` 去重（不会把同一批反复追加到 2000）；
3. 情报发现入库是**合并**，不会清空该扫描原有的风险发现。
"""

import datetime
from unittest.mock import MagicMock, patch

from opensca_scanner.core.intel import intel_collector as mod
from opensca_scanner.core.intel.intel_collector import (
    IntelCollector,
    _persist_intel_findings,
)


class TestGithubIncrementalParam:
    """GitHub 必须用 updated（since 无效）。"""

    def setup_method(self):
        self.collector = IntelCollector()

    def test_uses_updated_not_since(self):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = []
        with patch.object(self.collector._http_client, "get", return_value=resp) as get:
            self.collector._fetch_github_advisory(
                datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc))
        params = get.call_args.kwargs["params"]
        assert "since" not in params, "since 参数 GitHub 不支持，传了也不生效"
        assert params["updated"] == ">=2026-12-01T00:00:00Z"

    def test_no_time_filter_when_no_since(self):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = []
        with patch.object(self.collector._http_client, "get", return_value=resp) as get:
            self.collector._fetch_github_advisory()
        assert "updated" not in get.call_args.kwargs["params"]


class TestNewVulnsSemantics:
    """new_vulns 只算首次见到；已知集合去重。"""

    def _run(self, state, collected):
        collector = MagicMock()
        collector.collect_all.return_value = collected
        collector.match_components.return_value = []
        collector.generate_findings.return_value = []
        collector.push_notifications.return_value = {"sent": 0}

        saved = {}

        def fake_save(new_state):
            saved.update(new_state)

        with patch.object(mod, "IntelCollector", return_value=collector), \
                patch.object(mod, "get_intel_state", return_value=state), \
                patch.object(mod, "save_intel_state", side_effect=fake_save):
            result = mod.run_intel_cycle([])
        return result, saved

    def test_all_known_reports_zero_new(self):
        state = {"last_collect_time": None, "last_vuln_ids": ["GHSA-a", "GHSA-b"]}
        result, saved = self._run(state, [{"id": "GHSA-a"}, {"id": "GHSA-b"}])
        assert result["new_vulns"] == 0
        # 已知集合不增长（不会重复追加）
        assert saved["last_vuln_ids"] == ["GHSA-a", "GHSA-b"]

    def test_only_unseen_counted(self):
        state = {"last_collect_time": None, "last_vuln_ids": ["GHSA-a"]}
        result, saved = self._run(state, [{"id": "GHSA-a"}, {"id": "GHSA-c"}])
        assert result["new_vulns"] == 1
        assert saved["last_vuln_ids"] == ["GHSA-a", "GHSA-c"]

    def test_ids_deduplicated_on_repeat_runs(self):
        state = {"last_collect_time": None, "last_vuln_ids": []}
        _, saved = self._run(state, [{"id": "X"}])
        assert saved["last_vuln_ids"] == ["X"]
        # 第二轮同一个 X：不应重复出现在集合里
        state2 = {"last_collect_time": None, "last_vuln_ids": saved["last_vuln_ids"]}
        _, saved2 = self._run(state2, [{"id": "X"}])
        assert saved2["last_vuln_ids"] == ["X"]

    def test_known_list_capped_at_2000(self):
        state = {"last_collect_time": None,
                 "last_vuln_ids": [f"id-{i}" for i in range(1999)]}
        _, saved = self._run(state, [{"id": "id-new"}])
        assert len(saved["last_vuln_ids"]) == 2000
        assert saved["last_vuln_ids"][-1] == "id-new"


class TestPersistMergesInsteadOfOverwriting:
    """情报发现入库必须合并，不能清空原始扫描发现。"""

    def test_existing_findings_preserved(self):
        storage = MagicMock()
        storage.get.return_value = {
            "findings": [
                {"id": "scan-finding-1", "title": "原有漏洞"},
                {"id": "scan-finding-2", "title": "原有漏洞2"},
            ]
        }
        with patch("opensca_scanner.service.db.create_storage", return_value=storage):
            _persist_intel_findings([
                {"id": "intel-1", "scan_id": "s1", "title": "情报漏洞"},
            ])

        written = storage.set_findings.call_args.args[1]
        ids = [f["id"] for f in written]
        # 关键：原有两条仍在，情报发现被追加
        assert ids == ["scan-finding-1", "scan-finding-2", "intel-1"]

    def test_same_id_overridden_by_intel(self):
        storage = MagicMock()
        storage.get.return_value = {"findings": [{"id": "dup", "title": "旧"}]}
        with patch("opensca_scanner.service.db.create_storage", return_value=storage):
            _persist_intel_findings([
                {"id": "dup", "scan_id": "s1", "title": "新"},
            ])
        written = storage.set_findings.call_args.args[1]
        assert len(written) == 1
        assert written[0]["title"] == "新"

    def test_single_write_per_scan(self):
        storage = MagicMock()
        storage.get.return_value = {"findings": []}
        with patch("opensca_scanner.service.db.create_storage", return_value=storage):
            _persist_intel_findings([
                {"id": "a", "scan_id": "s1"},
                {"id": "b", "scan_id": "s1"},
                {"id": "c", "scan_id": "s2"},
            ])
        # 每个扫描只写一次（避免逐条覆盖）
        assert storage.set_findings.call_count == 2
