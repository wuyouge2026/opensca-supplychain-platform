"""组件维护活跃度评分规则测试。

重点锁住 C2 修复的**真实性**问题：没有任何数据源命中时**不产出结论**，
而不是用"默认中等活跃度"编造出一条"评分 43/100"的无依据 Finding。
"""

from __future__ import annotations

import json
from pathlib import Path

from opensca_scanner.core.models import Component
from opensca_scanner.core.rules.activity_score import ActivityScoreRule


def _rule(tmp_path: Path, snapshot: dict | None = None) -> ActivityScoreRule:
    snapshot_path = ""
    if snapshot is not None:
        path = tmp_path / "activity-snapshot.json"
        path.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
        snapshot_path = str(path)
    return ActivityScoreRule(
        cache_path=str(tmp_path / "activity-cache.sqlite"),
        enable_api=False,
        snapshot_path=snapshot_path,
    )


def _component(name: str = "totally-unknown-pkg", vendor: str = "acme") -> Component:
    return Component(name=name, version="1.0.0", vendor=vendor)


def test_no_data_source_means_no_finding(tmp_path: Path) -> None:
    """三个数据源都没命中 → 不产出 Finding（不再编造默认值算分）。"""
    rule = _rule(tmp_path)

    assert rule.analyze(_component(), {}) == []


def test_snapshot_hit_produces_finding_with_data_date(tmp_path: Path) -> None:
    """离线快照命中即可出结论，且必须带 dataDate 与来源标记。"""
    rule = _rule(
        tmp_path,
        {
            "dataDate": "2026-09-20",
            "repos": {
                "acme/totally-unknown-pkg": {
                    "stars": 3,
                    "last_commit_days": 900,
                    "open_issues": 40,
                    "archived": True,
                    "recent_releases_180d": 0,
                }
            },
        },
    )

    findings = rule.analyze(_component(), {})

    assert len(findings) == 1
    extra = findings[0].extra_data
    assert extra["source"] == "libpack-snapshot"
    assert extra["dataDate"] == "2026-09-20"
    assert extra["archived"] is True


def test_builtin_cache_hit_is_marked_as_builtin(tmp_path: Path) -> None:
    """内置样例表命中要能与其区分（早先这里与"编造值"共用同一个 source 文案）。"""
    rule = _rule(tmp_path)

    findings = rule.analyze(Component(name="request", version="2.88.2", vendor="request"), {})

    assert len(findings) == 1
    assert findings[0].extra_data["source"] == "builtin_cache"


def test_snapshot_without_data_date_is_ignored(tmp_path: Path) -> None:
    """缺 dataDate 的快照格式不合规 → 不加载（活跃度必须能说明数据有多新）。"""
    rule = _rule(tmp_path, {"repos": {"acme/totally-unknown-pkg": {"stars": 1}}})

    assert rule._snapshot == {}
    assert rule.analyze(_component(), {}) == []


def test_score_threshold_keeps_healthy_repos_silent(tmp_path: Path) -> None:
    """活跃度达标不产出 Finding（本规则只报"不活跃"）。"""
    rule = _rule(
        tmp_path,
        {
            "dataDate": "2026-09-20",
            "repos": {
                "acme/totally-unknown-pkg": {
                    "stars": 5000,
                    "last_commit_days": 2,
                    "open_issues": 10,
                    "archived": False,
                    "recent_releases_180d": 8,
                }
            },
        },
    )

    assert rule.analyze(_component(), {}) == []
