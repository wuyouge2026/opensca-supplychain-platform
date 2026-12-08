"""SPDX 许可证库刷新：合并既有条目时不能因格式差异整体失败。

回归背景（2026-12-08 情报刷新）：`run()` 把 `license_db.json` 整份 JSON 直接当列表传给
`map_spdx`，而线上文件是 `{source, fetched_at, licenses:[...]}` 的字典——迭代字典得到的是
**键名（str）**，`entry.get("spdx_id")` 立刻抛 `'str' object has no attribute 'get'`，
整个 spdx 刷新失败（其余源照常，所以现场只表现为"spdx: FAIL"）。
"""

from __future__ import annotations

from opensca_scanner.core.intel.libpack_refresh import map_spdx

PAYLOAD = {
    "licenseListVersion": "3.x",
    "licenses": [
        {"licenseId": "MIT", "name": "MIT License", "isOsiApproved": True},
        {"licenseId": "GPL-3.0-only", "name": "GPL v3", "isOsiApproved": True},
    ],
}


def test_merges_chinese_description_from_existing_entry() -> None:
    entries = map_spdx(PAYLOAD, [{"spdx_id": "MIT", "name": "MIT 许可证", "description": "宽松"}])
    mit = next(e for e in entries if e["spdx_id"] == "MIT")
    assert mit["name"] == "MIT 许可证"
    assert mit["description"] == "宽松"


def test_ignores_non_dict_entries_instead_of_crashing() -> None:
    # 历史 bug：把字典的键（str）当条目传入 → AttributeError
    entries = map_spdx(PAYLOAD, ["source", "fetched_at"])
    assert [e["spdx_id"] for e in entries] == ["MIT", "GPL-3.0-only"]
    assert entries[0]["name"] == "MIT License"


def test_handles_empty_or_missing_keep_existing() -> None:
    assert len(map_spdx(PAYLOAD, None)) == 2
    assert len(map_spdx(PAYLOAD, [])) == 2


def test_entries_without_spdx_id_are_skipped() -> None:
    entries = map_spdx(PAYLOAD, [{"name": "没有 id"}])
    assert len(entries) == 2
