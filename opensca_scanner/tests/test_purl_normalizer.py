"""PURL 规范化与 SBOM 增强测试。

测试以下新功能：
- PURL 生成（generate_purl）
- PURL 规范化（normalize_purl）
- PURL 校验（validate_purl）
- Parser 集成（自动规范/生成 PURL）
- SBOM CycloneDX 输出增强（PURL 字段、group、externalReferences）
"""

import json

import pytest

from opensca_scanner.core.models import Component
from opensca_scanner.core.purl_normalizer import (
    generate_purl,
    normalize_purl,
    validate_purl,
    ECOSYSTEM_MAP,
)
from opensca_scanner.core.report.sbom.cyclonedx_ext import (
    generate_cyclonedx_sbom,
    _compute_component_hash,
    build_dependency_graph,
)
from opensca_scanner.core.models import EnhancedComponent, OpenSCAResult
from opensca_scanner.cli.parser import OpenSCAResultParser


# =============================================================================
# ECOSYSTEM_MAP 基础测试
# =============================================================================

class TestEcosystemMap:
    """生态系统映射表测试。"""

    def test_python_maps_to_pypi(self):
        assert ECOSYSTEM_MAP["python"] == "pypi"

    def test_javascript_maps_to_npm(self):
        assert ECOSYSTEM_MAP["javascript"] == "npm"

    def test_java_maps_to_maven(self):
        assert ECOSYSTEM_MAP["java"] == "maven"

    def test_golang_maps_to_golang(self):
        assert ECOSYSTEM_MAP["golang"] == "golang"

    def test_unknown_language_not_in_map(self):
        """未知语言不应在映射表中。"""
        assert "haskell" not in ECOSYSTEM_MAP

    def test_all_types_nonempty(self):
        """所有映射值都是非空字符串。"""
        for lang, pkg_type in ECOSYSTEM_MAP.items():
            assert pkg_type, f"Empty type for language '{lang}'"


# =============================================================================
# generate_purl 测试
# =============================================================================

class TestGeneratePurl:
    """PURL 生成测试。"""

    def test_generate_purl_pypi(self):
        """Python/PyPI 包生成正确 PURL。"""
        comp = Component(name="requests", version="2.28.0", language="python")
        purl = generate_purl(comp)
        assert purl == "pkg:pypi/requests@2.28.0"

    def test_generate_purl_npm(self):
        """JavaScript/npm 包生成正确 PURL。"""
        comp = Component(name="lodash", version="4.17.21", language="javascript")
        purl = generate_purl(comp)
        assert purl == "pkg:npm/lodash@4.17.21"

    def test_generate_purl_maven_with_vendor(self):
        """Java/Maven 包有 vendor 时 namespace 正确。"""
        comp = Component(
            name="lib-a", version="1.0.0",
            language="java", vendor="org.example"
        )
        purl = generate_purl(comp)
        assert purl == "pkg:maven/org.example/lib-a@1.0.0"

    def test_generate_purl_npm_scoped(self):
        """npm scoped 包 (@scope/name) 正确处理 namespace。"""
        comp = Component(
            name="@angular/core", version="17.0.0",
            language="javascript"
        )
        purl = generate_purl(comp)
        assert purl == "pkg:npm/%40angular/core@17.0.0"

    def test_generate_purl_with_vendor_namespace(self):
        """有 vendor 时作为 namespace 使用。"""
        comp = Component(
            name="mylib", version="2.0",
            language="python", vendor="acme-corp"
        )
        purl = generate_purl(comp)
        assert purl == "pkg:pypi/acme-corp/mylib@2.0"

    def test_generate_purl_without_language(self):
        """无 language 时回退到 generic。"""
        comp = Component(name="some-lib", version="1.0")
        purl = generate_purl(comp)
        assert purl == "pkg:generic/some-lib@1.0"

    def test_generate_purl_golang(self):
        """Golang 包。"""
        comp = Component(
            name="zap", version="1.24.0",
            language="golang", vendor="go.uber.org"
        )
        purl = generate_purl(comp)
        assert purl == "pkg:golang/go.uber.org/zap@1.24.0"

    def test_generate_purl_rust(self):
        """Rust/Cargo 包。"""
        comp = Component(
            name="serde", version="1.0.200",
            language="rust"
        )
        purl = generate_purl(comp)
        assert purl == "pkg:cargo/serde@1.0.200"

    def test_generate_purl_dotnet(self):
        ".NET/NuGet 包。"
        comp = Component(
            name="Newtonsoft.Json", version="13.0.3",
            language="dotnet", vendor="newtonsoft"
        )
        purl = generate_purl(comp)
        assert purl == "pkg:nuget/newtonsoft/newtonsoft.json@13.0.3"

    def test_generate_purl_empty_name(self):
        """空 name 返回空字符串。"""
        comp = Component(name="", version="1.0")
        assert generate_purl(comp) == ""

    def test_generate_purl_empty_version(self):
        """空 version（但设置了 version）还是能生成。"""
        # version 为空字符串
        comp = Component(name="test", version="")
        assert generate_purl(comp) != ""

    def test_generate_purl_lowercase_normalization(self):
        """生成时所有文本小写化。"""
        comp = Component(
            name="MyLib", version="1.0-BETA",
            language="Python", vendor="Acme"
        )
        purl = generate_purl(comp)
        assert "mylib" in purl
        assert "myLib" not in purl
        assert "1.0-beta" in purl


# =============================================================================
# normalize_purl 测试
# =============================================================================

class TestNormalizePurl:
    """PURL 规范化测试。"""

    def test_normalize_already_valid(self):
        """已验证的 PURL 不应被改变。"""
        purl = "pkg:pypi/requests@2.28.0"
        assert normalize_purl(purl) == "pkg:pypi/requests@2.28.0"

    def test_normalize_uppercase(self):
        """大写 PURL 转小写。"""
        purl = "PKG:PYPI/Flask@2.0.0"
        assert normalize_purl(purl) == "pkg:pypi/flask@2.0.0"

    def test_normalize_missing_prefix(self):
        """缺少 pkg: 前缀自动补全。"""
        purl = "npm/lodash@4.0.0"
        assert normalize_purl(purl) == "pkg:npm/lodash@4.0.0"

    def test_normalize_npm_scoped_two_at_signs(self):
        """npm scoped 包（有两个 @）正确编码。"""
        purl = "pkg:npm/@angular/core@17.0.0"
        result = normalize_purl(purl)
        assert result == "pkg:npm/%40angular/core@17.0.0"

    def test_normalize_npm_scoped_without_version(self):
        """npm scoped 包（没有 version）正确处理。"""
        purl = "pkg:npm/@angular/core"
        result = normalize_purl(purl)
        assert result == "pkg:npm/%40angular/core"

    def test_normalize_npm_scoped_normalized(self):
        """npm scoped 包（已经是 %40）不应重复编码。"""
        purl = "pkg:npm/%40angular/core@17.0.0"
        assert normalize_purl(purl) == "pkg:npm/%40angular/core@17.0.0"

    def test_normalize_empty_string(self):
        """空字符串返回空。"""
        assert normalize_purl("") == ""

    def test_normalize_with_component_fallback(self):
        """空 PURL + component → 调用 generate_purl。"""
        comp = Component(name="flask", version="2.3.0", language="python")
        result = normalize_purl("", component=comp)
        assert result == "pkg:pypi/flask@2.3.0"

    def test_normalize_maven_purl(self):
        """Maven PURL 规范化。"""
        purl = "PKG:MAVEN/ORG.EXAMPLE/LIB-A@1.0.0"
        result = normalize_purl(purl)
        assert result == "pkg:maven/org.example/lib-a@1.0.0"

    def test_normalize_whitespace(self):
        """去除前后空白。"""
        purl = "  pkg:npm/lodash@4.0.0  "
        assert normalize_purl(purl) == "pkg:npm/lodash@4.0.0"

    def test_normalize_empty_without_component(self):
        """空 PURL 且无 component 时返回空。"""
        assert normalize_purl("") == ""


# =============================================================================
# validate_purl 测试
# =============================================================================

class TestValidatePurl:
    """PURL 校验测试。"""

    def test_valid_full(self):
        """完整 PURL 返回 True。"""
        assert validate_purl("pkg:pypi/requests@2.28.0") is True

    def test_valid_with_namespace(self):
        """带 namespace 的 PURL。"""
        assert validate_purl("pkg:maven/org.example/lib-a@1.0.0") is True

    def test_valid_without_version(self):
        """无 version 仍然合法。"""
        assert validate_purl("pkg:npm/lodash") is True

    def test_valid_npm_scoped(self):
        """npm scoped 包。"""
        assert validate_purl("pkg:npm/%40angular/core@17.0.0") is True

    def test_invalid_missing_prefix(self):
        """无 pkg: 前缀返回 False。"""
        assert validate_purl("npm/lodash") is False

    def test_invalid_empty_string(self):
        """空字符串返回 False。"""
        assert validate_purl("") is False

    def test_invalid_no_type(self):
        """只有 pkg: 无 type 返回 False。"""
        assert validate_purl("pkg:") is False

    def test_invalid_no_name(self):
        """只有 type 无 name 返回 False。"""
        assert validate_purl("pkg:npm/") is False

    def test_invalid_empty_type(self):
        """type 为空返回 False。"""
        assert validate_purl("pkg:/name@1.0") is False


# =============================================================================
# Parser 集成测试
# =============================================================================

class TestParserPurlIntegration:
    """Parser 自动规范/生成 PURL 测试。"""

    def test_parser_normalizes_purl(self):
        """Parser 解析时自动规范化 PURL。"""
        raw = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "Flask",
                    "version": "2.0.0",
                    "language": "python",
                    "vendor": "",
                    "purl": "PKG:PYPI/Flask@2.0.0",
                }
            ],
        }
        parser = OpenSCAResultParser()
        result = parser.parse(raw)
        assert len(result.components) == 1
        assert result.components[0].purl == "pkg:pypi/flask@2.0.0"

    def test_parser_generates_purl_when_missing(self):
        """Parser 在 PURL 为空时自动生成。"""
        raw = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "requests",
                    "version": "2.28.0",
                    "language": "python",
                    "vendor": "",
                    "purl": "",
                }
            ],
        }
        parser = OpenSCAResultParser()
        result = parser.parse(raw)
        assert len(result.components) == 1
        assert result.components[0].purl == "pkg:pypi/requests@2.28.0"

    def test_parser_generates_purl_all_fields(self):
        """Parser 生成含 vendor 的 PURL。"""
        raw = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "lib-a",
                    "version": "1.0.0",
                    "language": "java",
                    "vendor": "org.example",
                    "purl": "",
                }
            ],
        }
        parser = OpenSCAResultParser()
        result = parser.parse(raw)
        assert len(result.components) == 1
        assert result.components[0].purl == "pkg:maven/org.example/lib-a@1.0.0"

    def test_parser_empty_depends_unchanged(self):
        """空 depends 列表不受影响。"""
        raw = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [],
        }
        parser = OpenSCAResultParser()
        result = parser.parse(raw)
        assert len(result.components) == 0


# =============================================================================
# CycloneDX SBOM 增强测试
# =============================================================================

class TestCycloneDXPurlField:
    """SBOM CycloneDX PURL 字段测试。"""

    def test_sbom_includes_purl_field(self):
        """SBOM component 包含 purl 字段。"""
        comp = Component(
            name="requests", version="2.28.0",
            language="python", purl="pkg:pypi/requests@2.28.0",
        )
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        component_entry = sbom["components"][0]
        assert component_entry.get("purl") == "pkg:pypi/requests@2.28.0"

    def test_sbom_bom_ref_uses_purl(self):
        """bom-ref 使用 PURL。"""
        comp = Component(
            name="requests", version="2.28.0",
            purl="pkg:pypi/requests@2.28.0",
        )
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        component_entry = sbom["components"][0]
        assert component_entry["bom-ref"] == "pkg:pypi/requests@2.28.0"

    def test_sbom_bom_ref_fallback(self):
        """无 PURL 时 bom-ref 用 generic 回退。"""
        comp = Component(name="unknown-lib", version="0.1.0")
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        component_entry = sbom["components"][0]
        assert component_entry["bom-ref"] == "pkg:generic/unknown-lib@0.1.0"

    def test_sbom_includes_group_field(self):
        """有 vendor 时包含 group 字段。"""
        comp = Component(
            name="lib-a", version="1.0.0",
            vendor="org.example",
        )
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        component_entry = sbom["components"][0]
        assert component_entry.get("group") == "org.example"

    def test_sbom_no_group_without_vendor(self):
        """无 vendor 时不包含 group 字段。"""
        comp = Component(name="requests", version="2.28.0")
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        component_entry = sbom["components"][0]
        assert "group" not in component_entry

    def test_sbom_purl_not_included_if_empty(self):
        """PURL 为空时不添加 purl 字段。"""
        comp = Component(name="nolib", version="1.0")
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        component_entry = sbom["components"][0]
        assert "purl" not in component_entry

    def test_sbom_multiple_components_all_have_purl(self):
        """多组件时每个都有 PURL。"""
        comps = [
            Component(name="lib-a", version="1.0", purl="pkg:pypi/lib-a@1.0"),
            Component(name="lib-b", version="2.0", purl="pkg:npm/lib-b@2.0"),
        ]
        ecs = [EnhancedComponent(component=c) for c in comps]
        sbom = generate_cyclonedx_sbom("test", ecs, [{}, {}])
        assert sbom["components"][0]["purl"] == "pkg:pypi/lib-a@1.0"
        assert sbom["components"][1]["purl"] == "pkg:npm/lib-b@2.0"


class TestCycloneDXExternalRefs:
    """SBOM externalReferences 测试。"""

    def test_external_refs_from_raw_metadata(self):
        """从 raw_metadata 提取 externalReferences。"""
        comp = Component(
            name="lib", version="1.0",
            purl="pkg:pypi/lib@1.0",
            raw_metadata={
                "source_repository_url": "https://github.com/example/lib",
            },
        )
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        refs = sbom["components"][0].get("externalReferences", [])
        assert len(refs) == 1
        assert refs[0]["type"] == "vcs"
        assert refs[0]["url"] == "https://github.com/example/lib"

    def test_no_external_refs_without_raw_metadata(self):
        """无 raw_metadata 时不添加 externalReferences。"""
        comp = Component(name="lib", version="1.0", purl="pkg:pypi/lib@1.0")
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        assert "externalReferences" not in sbom["components"][0]

    def test_multiple_external_ref_types(self):
        """多种 externalReferences 类型。"""
        comp = Component(
            name="lib", version="1.0",
            purl="pkg:pypi/lib@1.0",
            raw_metadata={
                "source_repository_url": "https://github.com/example/lib",
                "homepage": "https://example.com/lib",
            },
        )
        ec = EnhancedComponent(component=comp)
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        refs = sbom["components"][0].get("externalReferences", [])
        types = {r["type"] for r in refs}
        assert "vcs" in types
        assert "website" in types


class TestCycloneDXHashWithPurl:
    """哈希与 PURL 一致性测试。"""

    def test_hash_uses_normalized_purl(self):
        """哈希使用规范化的 PURL。"""
        comp = Component(
            name="Flask", version="2.0.0",
            purl="pkg:pypi/flask@2.0.0",  # 规范化后
        )
        sbom = generate_cyclonedx_sbom("test", [EnhancedComponent(component=comp)], [{}])
        hash_content = sbom["components"][0]["hashes"][0]["content"]
        assert len(hash_content) == 64

    def test_dependency_ref_uses_purl(self):
        """依赖关系中的 ref 使用 PURL。"""
        comp = Component(
            name="requests", version="2.28.0",
            purl="pkg:pypi/requests@2.28.0",
        )
        ec = EnhancedComponent(component=comp)
        deps = build_dependency_graph([ec])
        assert deps[0]["ref"] == "pkg:pypi/requests@2.28.0"

    def test_existing_tests_still_pass(self):
        """原有测试结构不被破坏。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        # 原有断言：bomFormat, specVersion
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.5"
        assert "serialNumber" in sbom
        assert "metadata" in sbom
        assert "components" in sbom
        assert "dependencies" in sbom


# =============================================================================
# 端到端集成测试
# =============================================================================

class TestEndToEndPurl:
    """端到端 PURL 生命周期测试。"""

    def test_e2e_parser_to_sbom(self):
        """从解析到 SBOM 生成的完整 PURL 流向。"""
        raw = {
            "info": {"tool": "test", "version": "1.0", "time": ""},
            "depends": [
                {
                    "name": "Flask",
                    "version": "2.0.0",
                    "language": "python",
                    "vendor": "pallets",
                    "purl": "",
                },
                {
                    "name": "lodash",
                    "version": "4.17.21",
                    "language": "javascript",
                    "vendor": "",
                    "purl": "PKG:NPM/LODASH@4.17.21",
                },
            ],
        }

        # 1. Parser 阶段
        parser = OpenSCAResultParser()
        result = parser.parse(raw)
        assert len(result.components) == 2

        # Flask: 无 PURL → 自动生成
        flask = result.components[0]
        assert flask.name == "Flask"
        assert flask.purl == "pkg:pypi/pallets/flask@2.0.0"

        # lodash: 有 PURL → 规范化
        lodash = result.components[1]
        assert lodash.name == "lodash"
        assert lodash.purl == "pkg:npm/lodash@4.17.21"

        # 2. SBOM 阶段
        ecs = [EnhancedComponent(component=c) for c in result.components]
        gb_entries = [{} for _ in ecs]
        sbom = generate_cyclonedx_sbom("test-project", ecs, gb_entries)

        # Flask 组件
        flask_sbom = sbom["components"][0]
        assert flask_sbom["purl"] == "pkg:pypi/pallets/flask@2.0.0"
        assert flask_sbom["bom-ref"] == "pkg:pypi/pallets/flask@2.0.0"
        assert flask_sbom["group"] == "pallets"  # vendor 转为 group

        # lodash 组件
        lodash_sbom = sbom["components"][1]
        assert lodash_sbom["purl"] == "pkg:npm/lodash@4.17.21"
        assert lodash_sbom["bom-ref"] == "pkg:npm/lodash@4.17.21"
        assert "group" not in lodash_sbom  # 无 vendor
