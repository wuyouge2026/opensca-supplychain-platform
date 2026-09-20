"""trivy 依赖关系 → 平台 bom-ref 的映射（供应链拓扑的边来源）。

关键点（都是"图看着有边、其实连错/连不上"的高发区）：
1. 根节点（trivy 用 uuid 引用）必须映射到根坐标，否则"项目→直接依赖"这批最有价值的边全丢；
2. 包按 name@version 映射（平台 bom-ref 是 ``pkg:generic/name@version``）；
3. 同名多版本且无法确定时宁可不连，也不指错——指错比缺失更难查。
"""

from opensca_scanner.core.report.sbom.cyclonedx_ext import trivy_edges_to_bom_refs


class _Component:
    def __init__(self, name, version, purl=""):
        self.name = name
        self.version = version
        self.purl = purl


class _Enhanced:
    def __init__(self, name, version, purl=""):
        self.component = _Component(name, version, purl)


TRIVY_DOC = {
    "components": [
        {"bom-ref": "root-uuid", "type": "application", "name": "graph-e2e-target"},
        {"bom-ref": "pkg:npm/axios@0.21.1", "type": "library", "name": "axios", "version": "0.21.1"},
        {"bom-ref": "pkg:npm/lodash@4.17.20", "type": "library", "name": "lodash", "version": "4.17.20"},
    ],
    "dependencies": [
        {"ref": "root-uuid", "dependsOn": ["pkg:npm/axios@0.21.1", "pkg:npm/lodash@4.17.20"]},
    ],
}

COMPONENTS = [_Enhanced("axios", "0.21.1"), _Enhanced("lodash", "4.17.20")]


def test_根节点映射到根坐标_直接依赖不会丢():
    edges = trivy_edges_to_bom_refs(TRIVY_DOC, COMPONENTS, "pkg:generic/demo:root")

    assert edges == [
        {
            "ref": "pkg:generic/demo:root",
            "dependsOn": ["pkg:generic/axios@0.21.1", "pkg:generic/lodash@4.17.20"],
        }
    ]


def test_没有根坐标时根边丢弃_不造假节点():
    assert trivy_edges_to_bom_refs(TRIVY_DOC, COMPONENTS, "") == []


def test_平台有purl时按purl映射():
    components = [_Enhanced("axios", "0.21.1", purl="pkg:npm/axios@0.21.1"), _Enhanced("lodash", "4.17.20")]

    edges = trivy_edges_to_bom_refs(TRIVY_DOC, components, "pkg:generic/demo:root")

    assert edges[0]["dependsOn"][0] == "pkg:npm/axios@0.21.1"


def test_映射不到的包不进边():
    doc = {
        "components": [
            {"bom-ref": "pkg:npm/unknown@1", "type": "library", "name": "unknown", "version": "1"}
        ],
        "dependencies": [{"ref": "pkg:npm/unknown@1", "dependsOn": ["pkg:npm/axios@0.21.1"]}],
    }

    assert trivy_edges_to_bom_refs(doc, COMPONENTS, "pkg:generic/demo:root") == []


def test_同名多版本且无法确定时_宁可不连():
    components = [_Enhanced("lodash", "4.17.20"), _Enhanced("lodash", "4.17.21")]
    doc = {
        "components": [{"bom-ref": "some-ref", "type": "library", "name": "lodash"}],
        "dependencies": [{"ref": "root", "dependsOn": ["some-ref"]}],
    }

    assert trivy_edges_to_bom_refs(doc, components, "pkg:generic/demo:root") == []


def test_锁文件节点也归到根():
    doc = {
        "components": [
            {"bom-ref": "lock-uuid", "type": "file", "name": "package-lock.json"},
            {"bom-ref": "pkg:npm/axios@0.21.1", "type": "library", "name": "axios", "version": "0.21.1"},
        ],
        "dependencies": [{"ref": "lock-uuid", "dependsOn": ["pkg:npm/axios@0.21.1"]}],
    }

    edges = trivy_edges_to_bom_refs(doc, COMPONENTS, "pkg:generic/demo:root")

    assert edges == [
        {"ref": "pkg:generic/demo:root", "dependsOn": ["pkg:generic/axios@0.21.1"]}
    ]
