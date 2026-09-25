"""BOM 对比（漂移检测）测试。

为什么值得测：diff 的典型误用是"改动版本被拆成 新增+删除"两条噪声，
或"匹配键退化"时不告知调用方。这里把这两点都钉住。
"""

from __future__ import annotations

from opensca_scanner.core.report.sbom.bom_diff import diff_boms, normalize_bom


def _cdx(*items: tuple[str, str, str]) -> dict:
    return {"components": [{"name": n, "version": v, "purl": p} for n, v, p in items]}


def test_normalize_supports_cyclonedx():
    table = normalize_bom(_cdx(("lodash", "4.17.11", "pkg:npm/lodash@4.17.11")))

    assert list(table) == ["pkg:npm/lodash@4.17.11"]
    assert table["pkg:npm/lodash@4.17.11"]["version"] == "4.17.11"


def test_normalize_supports_spdx_external_refs():
    doc = {
        "packages": [
            {
                "name": "lodash",
                "versionInfo": "4.17.11",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.11"}],
            }
        ]
    }

    table = normalize_bom(doc)

    assert table["pkg:npm/lodash@4.17.11"]["purl"] == "pkg:npm/lodash@4.17.11"


def test_normalize_tolerates_bad_input():
    assert normalize_bom(None) == {}
    assert normalize_bom({"components": "not-a-list"}) == {}
    assert normalize_bom({"components": [None, 42]}) == {}


def test_diff_detects_added_removed_unchanged():
    old = _cdx(("lodash", "4.17.11", "pkg:npm/lodash@4.17.11"), ("axios", "0.21.1", "pkg:npm/axios@0.21.1"))
    new = _cdx(("lodash", "4.17.11", "pkg:npm/lodash@4.17.11"), ("express", "4.18.2", "pkg:npm/express@4.18.2"))

    result = diff_boms(old, new)

    assert result["summary"] == {"oldTotal": 2, "newTotal": 2, "added": 1, "removed": 1, "changed": 0}
    assert result["added"][0]["name"] == "express"
    assert result["removed"][0]["name"] == "axios"
    assert result["unchanged"] == 1
    assert result["matchKey"] == "purl"


def test_diff_detects_version_change_via_name_version_key():
    """没有 purl 时用 name@version 匹配，版本变化表现为 新增+移除（并在 matchKey 里明示）。"""
    old = {"components": [{"name": "lodash", "version": "4.17.11"}]}
    new = {"components": [{"name": "lodash", "version": "4.17.21"}]}

    result = diff_boms(old, new)

    assert result["summary"]["added"] == 1
    assert result["summary"]["removed"] == 1
    assert result["matchKey"] == "name@version"


def test_diff_reports_changed_when_same_key_different_version():
    """同 purl 而版本不同（上游改写/同 purl 多版本）要单独归入 changed，而不是静默算 unchanged。"""
    old = {"components": [{"name": "lodash", "version": "4.17.11", "purl": "pkg:npm/lodash"}]}
    new = {"components": [{"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash"}]}

    result = diff_boms(old, new)

    assert result["summary"]["changed"] == 1
    assert result["changed"][0]["fromVersion"] == "4.17.11"


def test_diff_of_identical_boms_is_empty():
    doc = _cdx(("lodash", "4.17.11", "pkg:npm/lodash@4.17.11"))

    result = diff_boms(doc, doc)

    assert result["summary"] == {"oldTotal": 1, "newTotal": 1, "added": 0, "removed": 0, "changed": 0}
    assert result["unchanged"] == 1


def test_diff_handles_empty_sides():
    result = diff_boms(None, _cdx(("lodash", "4.17.11", "pkg:npm/lodash@4.17.11")))

    assert result["summary"]["added"] == 1
    assert result["summary"]["removed"] == 0
