"""SBOM 合规性测试（GB/T 47020-2026）。

测试 CycloneDX SBOM 的以下合规特性：
- 组件哈希值（SHA256）
- 依赖关系边列表
- SBOM 数字签名
"""

import hashlib
import json

import pytest

from opensca_scanner.core.report.sbom.cyclonedx_ext import (
    generate_cyclonedx_sbom,
    sign_sbom,
    _compute_component_hash,
    build_dependency_graph,
)
from opensca_scanner.core.report.sbom.gb_t_43698 import map_component_to_gb
from opensca_scanner.core.models import Component, EnhancedComponent, OpenSCAResult


class TestComponentHash:
    """组件哈希值测试（P0 #1）。"""

    def test_hash_consistency(self):
        """相同组件生成相同哈希。"""
        c1 = Component(name="lodash", version="4.17.20")
        c2 = Component(name="lodash", version="4.17.20")
        assert _compute_component_hash(c1) == _compute_component_hash(c2)

    def test_hash_different_version(self):
        """不同版本生成不同哈希。"""
        c1 = Component(name="lodash", version="4.17.20")
        c2 = Component(name="lodash", version="4.17.21")
        assert _compute_component_hash(c1) != _compute_component_hash(c2)

    def test_hash_different_name(self):
        """不同名称生成不同哈希。"""
        c1 = Component(name="lodash", version="4.17.20")
        c2 = Component(name="lodash-es", version="4.17.20")
        assert _compute_component_hash(c1) != _compute_component_hash(c2)

    def test_hash_format(self):
        """SHA256 十六进制格式。"""
        comp = Component(name="test", version="1.0")
        h = _compute_component_hash(comp)
        assert len(h) == 64  # SHA256 十六进制 = 64 字符
        assert all(c in "0123456789abcdef" for c in h)

    def test_hash_with_purl(self):
        """带 PURL 的组件使用 PURL 计算哈希。"""
        comp = Component(name="pkg", version="1.0", purl="pkg:npm/pkg@1.0")
        h = _compute_component_hash(comp)
        # 应与使用 purl 计算的结果一致
        expected = hashlib.sha256("pkg:npm/pkg@1.0".encode("utf-8")).hexdigest()
        assert h == expected

    def test_hash_with_vendor_and_language(self):
        """带 vendor 和 language 的组件哈希包含这些信息。"""
        comp = Component(name="pkg", version="1.0", vendor="acme", language="python")
        h = _compute_component_hash(comp)
        identity = "pkg@1.0|acme|python"
        expected = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        assert h == expected


class TestCycloneDXSBOM:
    """CycloneDX SBOM 结构测试（P0 #1 + P0 #2）。"""

    def test_generate_hashes_field(self):
        """SBOM 包含 hashes 字段。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        assert "components" in sbom
        assert len(sbom["components"]) == 1
        assert "hashes" in sbom["components"][0]
        assert sbom["components"][0]["hashes"][0]["alg"] == "SHA-256"

    def test_hash_content_is_valid_sha256(self):
        """哈希字段内容是有效的 SHA256。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        hash_content = sbom["components"][0]["hashes"][0]["content"]
        assert len(hash_content) == 64
        assert all(c in "0123456789abcdef" for c in hash_content)

    def test_generate_dependencies_field(self):
        """SBOM 包含 dependencies 字段。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        assert "dependencies" in sbom
        assert len(sbom["dependencies"]) >= 1

    def test_generate_bom_ref(self):
        """bom-ref 格式正确。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        ref = sbom["components"][0]["bom-ref"]
        assert ref.startswith("pkg:")

    def test_serial_number_format(self):
        """serialNumber 格式正确。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        assert sbom["serialNumber"].startswith("urn:uuid:")

    def test_hashes_and_dependencies_multiple_components(self):
        """多组件时每个组件都有 hashes，dependencies 包含所有组件。"""
        ec1 = EnhancedComponent(component=Component(name="pkg1", version="1.0"))
        ec2 = EnhancedComponent(component=Component(name="pkg2", version="2.0"))
        sbom = generate_cyclonedx_sbom("test", [ec1, ec2], [{}, {}])
        assert len(sbom["components"]) == 2
        for comp in sbom["components"]:
            assert "hashes" in comp
            assert comp["hashes"][0]["alg"] == "SHA-256"
        assert len(sbom["dependencies"]) == 2


class TestDependencyGraph:
    """依赖关系图测试（P0 #2）。"""

    def test_build_without_raw(self):
        """无原始数据时生成空的依赖关系。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        deps = build_dependency_graph([ec])
        assert len(deps) >= 1
        assert "ref" in deps[0]
        assert "dependsOn" in deps[0]

    def test_build_with_raw_dependencies(self):
        """有原始依赖数据时正确转换。"""
        ec1 = EnhancedComponent(component=Component(name="root", version="1.0"))
        ec2 = EnhancedComponent(component=Component(name="dep1", version="1.0"))
        result = OpenSCAResult(
            tool_name="opensca-cli",
            raw_json={
                "dependencies": [
                    {"name": "root", "depends": ["dep1"]},
                ],
            },
        )
        deps = build_dependency_graph([ec1, ec2], result)
        assert len(deps) >= 1
        root_dep = next(d for d in deps if "root" in d["ref"])
        assert "dep1" in root_dep["dependsOn"][0]

    def test_bom_ref_consistency(self):
        """依赖关系中的 ref 与组件 bom-ref 一致。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        comp_ref = sbom["components"][0]["bom-ref"]
        dep_ref = sbom["dependencies"][0]["ref"]
        assert comp_ref == dep_ref


class TestSBOMSigning:
    """SBOM 签名测试（P0 #3）。"""

    def test_sign_without_key(self):
        """无私钥时标记为 UNSIGNED。"""
        sbom = {"bomFormat": "CycloneDX"}
        signed = sign_sbom(sbom, private_key_path="")
        assert signed["signature"]["value"] == "UNSIGNED"
        assert signed["signature"]["algorithm"] == "SHA-256"

    def test_sign_preserves_fields(self):
        """签名不破坏原始字段。"""
        sbom = {"bomFormat": "CycloneDX", "version": 1}
        signed = sign_sbom(sbom)
        assert signed["bomFormat"] == "CycloneDX"
        assert signed["version"] == 1

    def test_signature_algorithm_present(self):
        """签名包含算法信息。"""
        sbom = {"test": True}
        signed = sign_sbom(sbom)
        assert "algorithm" in signed["signature"]

    def test_signature_signer_present(self):
        """签名包含签名者信息。"""
        sbom = {"test": True}
        signed = sign_sbom(sbom)
        assert signed["signature"]["signer"]["name"] == "opensca-scanner"

    def test_sign_cyclonedx_sbom_preserves_all_fields(self):
        """完整的 CycloneDX SBOM 签名后所有字段保持完整。"""
        ec = EnhancedComponent(component=Component(name="pkg", version="1.0"))
        sbom = generate_cyclonedx_sbom("test", [ec], [{}])
        original_keys = set(sbom.keys())
        signed = sign_sbom(sbom)
        # 签名只增加 signature 字段，不删除任何字段
        assert set(signed.keys()) == original_keys | {"signature"}
        assert signed["bomFormat"] == "CycloneDX"
        assert len(signed["components"]) == 1
