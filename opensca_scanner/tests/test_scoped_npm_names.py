"""npm 作用域包名（@scope/name）不得被上游解析结果吞掉。

背景（任务 90 人工复核）：真实依赖是 ``@napi-rs/canvas@0.1.100`` 及其
12 个平台子包，但 opensca-cli 输出的 ``name`` 字段丢了 scope，只剩
``canvas`` / ``canvas-linux-x64-gnu``。后果不是显示难看，而是**规则误判**：

1. AI 恶意包检测看到裸名 ``canvas-linux-arm-gnueabihf``，形似对合法包的
   抢注（typosquat），给出 51%~55% 的"恶意"概率 → 5 条 medium 误报；
2. 恶意包黑名单按裸名 ``canvas`` 命中真实的 canvas DoS 公告
   GHSA-vpq5-4rc8-c222 → 1 条 **critical** 误报，落在完全不同的包上
   （@napi-rs/canvas 与 Automattic 的 canvas 是两个不相干的包）。

purl 字段是准确的（``pkg:npm/%40napi-rs/canvas@0.1.100``），所以以 purl
为准回填完整包名是可靠且最小的修法。
"""

from __future__ import annotations

from opensca_scanner.cli.parser import OpenSCAResultParser
from opensca_scanner.core.purl_normalizer import full_name_from_purl


class TestFullNameFromPurl:
    def test_scoped_npm_purl_returns_scoped_name(self) -> None:
        assert full_name_from_purl("pkg:npm/%40napi-rs/canvas@0.1.100") == "@napi-rs/canvas"

    def test_scoped_npm_purl_with_literal_at_sign(self) -> None:
        # 上游有时不按规范编码，直接给 @scope/name
        assert full_name_from_purl("pkg:npm/@napi-rs/canvas@0.1.100") == "@napi-rs/canvas"

    def test_scoped_platform_subpackage(self) -> None:
        assert (
            full_name_from_purl("pkg:npm/%40napi-rs/canvas-linux-x64-gnu@0.1.100")
            == "@napi-rs/canvas-linux-x64-gnu"
        )

    def test_unscoped_npm_purl_returns_none(self) -> None:
        # 无 scope 时不该改动调用方的 name
        assert full_name_from_purl("pkg:npm/tr46@0.0.3") is None

    def test_non_npm_ecosystem_returns_none(self) -> None:
        # maven/pypi 的命名空间语义不同，不能套用 @scope 规则
        assert full_name_from_purl("pkg:maven/org.example/lib-a@1.0.0") is None
        assert full_name_from_purl("pkg:pypi/requests@2.28.0") is None

    def test_empty_and_garbage_inputs(self) -> None:
        assert full_name_from_purl("") is None
        assert full_name_from_purl("not-a-purl") is None


class TestParserKeepsScope:
    @staticmethod
    def _raw(entries: list[dict]) -> dict:
        return {
            "info": {"tool": "opensca-cli", "version": "v3.0.11", "time": "2026-12-07T00:00:00Z"},
            "depends": entries,
        }

    def test_scoped_name_restored_from_purl(self) -> None:
        parser = OpenSCAResultParser()
        result = parser.parse(self._raw([
            {
                "name": "canvas",
                "version": "0.1.100",
                "language": "javascript",
                "purl": "pkg:npm/%40napi-rs/canvas@0.1.100",
            }
        ]))
        assert [c.name for c in result.components] == ["@napi-rs/canvas"]

    def test_scoped_name_kept_when_already_correct(self) -> None:
        parser = OpenSCAResultParser()
        result = parser.parse(self._raw([
            {
                "name": "@napi-rs/canvas",
                "version": "0.1.100",
                "language": "javascript",
                "purl": "pkg:npm/%40napi-rs/canvas@0.1.100",
            }
        ]))
        assert [c.name for c in result.components] == ["@napi-rs/canvas"]

    def test_unscoped_component_untouched(self) -> None:
        parser = OpenSCAResultParser()
        result = parser.parse(self._raw([
            {"name": "tr46", "version": "0.0.3", "language": "javascript", "purl": ""}
        ]))
        assert [c.name for c in result.components] == ["tr46"]

    def test_duplicate_after_correction_is_deduplicated(self) -> None:
        """上游同一包出现两次（一次带 scope、一次不带）应去重成一条。"""
        parser = OpenSCAResultParser()
        result = parser.parse(self._raw([
            {
                "name": "canvas",
                "version": "0.1.100",
                "language": "javascript",
                "purl": "pkg:npm/%40napi-rs/canvas@0.1.100",
            },
            {
                "name": "@napi-rs/canvas",
                "version": "0.1.100",
                "language": "javascript",
                "purl": "pkg:npm/%40napi-rs/canvas@0.1.100",
            },
        ]))
        assert [c.name for c in result.components] == ["@napi-rs/canvas"]


def test_cyclonedx_components_keep_npm_scope() -> None:
    """CycloneDX 依赖文档路径同样要回填作用域（任务 90 的组件实际来自这条路径）。"""
    from opensca_scanner.cli.scan_engine import components_from_dependency_document

    doc = {
        "components": [
            {
                "type": "library",
                "name": "canvas",
                "version": "0.1.100",
                "purl": "pkg:npm/%40napi-rs/canvas@0.1.100",
                "bom-ref": "pkg:npm/%40napi-rs/canvas@0.1.100",
            },
            {
                "type": "library",
                "name": "tr46",
                "version": "0.0.3",
                "purl": "pkg:npm/tr46@0.0.3",
                "bom-ref": "pkg:npm/tr46@0.0.3",
            },
        ]
    }
    comps = components_from_dependency_document(doc)
    assert [c.name for c in comps] == ["@napi-rs/canvas", "tr46"]
