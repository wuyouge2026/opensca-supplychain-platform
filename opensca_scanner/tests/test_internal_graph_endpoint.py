"""内部供应链拓扑端点的行为测试。

校验重点：
- 按负载即可算图，不依赖本服务的扫描结果存储；
- 返回结构稳定（nodes/edges/criticalPath/stats/summary），Java 侧可直接回传前端；
- 脏负载（缺字段、类型不对、多余字段）不得抛错——这是服务间接口，稳定性优先。
"""

from opensca_scanner.service.routers.internal_graph import supply_chain_graph

COMPONENTS = [
    {"bom-ref": "app@1.0.0", "name": "app", "version": "1.0.0"},
    {"purl": "pkg:npm/axios@0.21.1", "name": "axios", "version": "0.21.1", "ecosystem": "npm"},
    {"purl": "pkg:npm/follow-redirects@1.14.0", "name": "follow-redirects", "version": "1.14.0", "ecosystem": "npm"},
]
DEPENDENCIES = [
    {"ref": "app@1.0.0", "dependsOn": ["pkg:npm/axios@0.21.1"]},
    {"ref": "pkg:npm/axios@0.21.1", "dependsOn": ["pkg:npm/follow-redirects@1.14.0"]},
]
FINDINGS = [{"component": "pkg:npm/follow-redirects@1.14.0", "severity": "critical"}]


def test_完整负载返回结构与摘要():
    result = supply_chain_graph(
        {
            "components": COMPONENTS,
            "dependencies": DEPENDENCIES,
            "findings": FINDINGS,
        }
    )

    assert set(result) >= {"nodes", "edges", "criticalPath", "stats", "summary"}
    assert result["stats"]["nodes"] == 3
    assert result["stats"]["edges"] == 2
    assert result["criticalPath"] == [
        "app@1.0.0",
        "pkg:npm/axios@0.21.1",
        "pkg:npm/follow-redirects@1.14.0",
    ]
    # 摘要供报告直接消费（不要求报告侧再算一遍）
    assert result["summary"]["topNodes"][0]["name"] == "follow-redirects"
    assert [node["name"] for node in result["summary"]["criticalPath"]] == [
        "app",
        "axios",
        "follow-redirects",
    ]


def test_空负载返回空图而不是报错():
    result = supply_chain_graph({})

    assert result["nodes"] == []
    assert result["edges"] == []
    assert result["criticalPath"] == []
    assert result["stats"]["nodes"] == 0
    assert result["summary"]["topNodes"] == []


def test_二进制成分与多余字段都不影响():
    result = supply_chain_graph(
        {
            "components": COMPONENTS,
            "dependencies": DEPENDENCIES,
            "binary_components": [{"name": "openssl", "version": "1.1.1t", "ecosystem": "system"}],
            "unexpected_field": {"whatever": True},
            "top_n": "not-a-number",
        }
    )

    by_id = {node["id"]: node for node in result["nodes"]}
    assert by_id["system:openssl@1.1.1t"]["source"] == "binary"
    # top_n 传了非数字：回落到默认 5，不因脏参数失败
    assert isinstance(result["summary"]["topNodes"], list)
