"""SPDX SBOM 导出测试。

重点：① 结构合法（SPDX 2.3 必需字段齐全、SPDXID 合法）② **不伪造**——
下载地址/许可证结论拿不到就写 NOASSERTION ③ 依赖边只在真有时才写（宁缺勿造）。
"""

from __future__ import annotations

from opensca_scanner.core.models import Component
from opensca_scanner.core.report.sbom.spdx_ext import generate_spdx_sbom


def _component(**kwargs) -> Component:
    return Component(name=kwargs.pop("name", "lodash"), version=kwargs.pop("version", "4.17.11"), **kwargs)


def test_document_skeleton_is_spdx_23():
    doc = generate_spdx_sbom("示例项目", [_component()], created="2026-09-25T00:00:00Z")

    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["dataLicense"] == "CC0-1.0"
    assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
    assert doc["name"] == "示例项目"
    assert doc["creationInfo"]["created"] == "2026-09-25T00:00:00Z"
    assert doc["documentNamespace"].startswith("https://opensca.local/spdx/")


def test_package_id_derived_from_purl_and_sanitized():
    doc = generate_spdx_sbom("p", [_component(purl="pkg:npm/lodash@4.17.11")], created="2026-09-25T00:00:00Z")

    spdx_id = doc["packages"][0]["SPDXID"]
    # SPDX 只允许 [A-Za-z0-9.-]，冒号/@ 必须被规范化
    assert spdx_id.startswith("SPDXRef-Package-pkg-npm-lodash-4.17.11")
    assert ":" not in spdx_id and "@" not in spdx_id


def test_missing_fields_are_noassertion_not_fabricated():
    doc = generate_spdx_sbom("p", [_component()], created="2026-09-25T00:00:00Z")

    package = doc["packages"][0]
    assert package["downloadLocation"] == "NOASSERTION"
    assert package["licenseConcluded"] == "NOASSERTION"
    assert package["licenseDeclared"] == "NOASSERTION"
    assert package["supplier"] == "NOASSERTION"
    assert package["filesAnalyzed"] is False


def test_license_and_supplier_and_purl_ref_are_mapped():
    doc = generate_spdx_sbom(
        "p",
        [_component(vendor="Apache", license_spdx_id="Apache-2.0", purl="pkg:maven/g/a@1.0")],
        created="2026-09-25T00:00:00Z",
    )

    package = doc["packages"][0]
    assert package["licenseDeclared"] == "Apache-2.0"
    assert package["supplier"] == "Organization: Apache"
    assert package["externalRefs"][0]["referenceType"] == "purl"


def test_document_describes_every_package():
    doc = generate_spdx_sbom("p", [_component(name="a"), _component(name="b")], created="2026-09-25T00:00:00Z")

    describes = [r for r in doc["relationships"] if r["relationshipType"] == "DESCRIBES"]
    assert len(describes) == 2
    assert {r["relatedSpdxElement"] for r in describes} == {p["SPDXID"] for p in doc["packages"]}


def test_depends_on_only_when_dependency_edges_exist():
    components = [
        _component(name="app", version="1.0.0", purl="pkg:npm/app@1.0.0"),
        _component(name="lodash", version="4.17.11", purl="pkg:npm/lodash@4.17.11"),
    ]
    doc = generate_spdx_sbom(
        "p",
        components,
        trivy_dependencies={"dependencies": [{"ref": "pkg:npm/app@1.0.0", "dependsOn": ["pkg:npm/lodash@4.17.11"]}]},
        created="2026-09-25T00:00:00Z",
    )

    depends = [r for r in doc["relationships"] if r["relationshipType"] == "DEPENDS_ON"]
    assert len(depends) == 1
    assert depends[0]["spdxElementId"].endswith("pkg-npm-app-1.0.0")


def test_no_edges_no_fabricated_depends_on():
    doc = generate_spdx_sbom("p", [_component(purl="pkg:npm/a@1.0.0")], created="2026-09-25T00:00:00Z")

    assert not [r for r in doc["relationships"] if r["relationshipType"] == "DEPENDS_ON"]


def test_unknown_edge_ref_is_ignored():
    """依赖文档里有、组件清单里没有的 ref 不能凭空造出关系。"""
    doc = generate_spdx_sbom(
        "p",
        [_component(purl="pkg:npm/a@1.0.0")],
        trivy_dependencies={"dependencies": [{"ref": "pkg:npm/ghost@9.9.9", "dependsOn": ["pkg:npm/a@1.0.0"]}]},
        created="2026-09-25T00:00:00Z",
    )

    assert not [r for r in doc["relationships"] if r["relationshipType"] == "DEPENDS_ON"]
