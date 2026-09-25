"""SPDX 许可证清单端点测试（②：防止"填错 ID 导致策略静默不生效"）。

要点：清单缺失时必须返回 `available=false` + 明确 notice，**不是空列表**——
空列表会被前端读成"没有任何合法许可证"，反而把"没数据"变成误导。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opensca_scanner.service import license as license_service


def _call(**kwargs):
    return license_service.spdx_ids(**{"query": "", "include_deprecated": True, "limit": 0, "user": None, **kwargs})


def test_returns_committed_spdx_list() -> None:
    payload = _call()

    assert payload["available"] is True
    assert payload["total"] >= 700  # SPDX 全量清单（当前 740 条）
    ids = {item["id"] for item in payload["licenses"]}
    assert {"MIT", "Apache-2.0", "GPL-3.0-only", "AGPL-3.0-only"} <= ids
    assert payload["licenseListVersion"]


def test_query_filters_by_id_or_name() -> None:
    payload = _call(query="gpl-3")

    assert payload["count"] < payload["total"]
    assert all("gpl-3" in (item["id"] + item["name"]).lower() for item in payload["licenses"])


def test_can_exclude_deprecated_ids() -> None:
    payload = _call(query="gpl-3.0", include_deprecated=False)

    assert payload["licenses"], "过滤后不该为空（至少还有 -only/-or-later 形式）"
    assert all(item["deprecated"] is False for item in payload["licenses"])


def test_limit_is_applied() -> None:
    assert _call(limit=5)["count"] == 5


def test_missing_list_reports_not_ready_instead_of_empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(license_service, "_SPDX_LIST_PATH", tmp_path / "missing.json")

    payload = _call()

    assert payload["available"] is False
    assert payload["licenses"] == []
    assert "未就绪" in payload["notice"]
    assert "不要据此判定" in payload["notice"]


def test_rules_dir_list_takes_precedence_over_packaged_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """规则目录（libpack `platform/` 或 OPENSCA_RULES_DIR）里的清单优先。

    断网现场靠它随库包刷新 SPDX 清单：文件放进 libpack 后端点必须能读到，
    否则会得出"libpack 没生效"的错误结论（这正是一处已修复的文档-实现偏离）。
    """
    rules = tmp_path / "platform"
    rules.mkdir()
    external = {
        "licenseListVersion": "unit-test-1",
        "generatedFrom": "unit-test",
        "licenses": [{"id": "MIT", "name": "MIT License", "deprecated": False}],
    }
    (rules / "spdx-license-list.json").write_text(json.dumps(external), encoding="utf-8")
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(rules))
    monkeypatch.setattr(license_service, "_SPDX_LIST_PATH", None)

    payload = _call()

    assert payload["available"] is True
    assert payload["licenseListVersion"] == "unit-test-1"
    assert payload["total"] == 1
    assert payload["licenses"] == [{"id": "MIT", "name": "MIT License", "deprecated": False}]


def test_rules_dir_without_list_falls_back_to_packaged_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """规则目录存在但内里没有该文件时，必须回落包内副本。

    否则现场只配了 OPENSCA_RULES_DIR、目录内又没分发本文件，端点会从"可用"倒退成"未就绪"。
    """
    rules = tmp_path / "platform"
    rules.mkdir()
    monkeypatch.setenv("OPENSCA_RULES_DIR", str(rules))
    monkeypatch.setattr(license_service, "_SPDX_LIST_PATH", None)

    payload = _call()

    assert payload["available"] is True
    assert payload["total"] >= 700
