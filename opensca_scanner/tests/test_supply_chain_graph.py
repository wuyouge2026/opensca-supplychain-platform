"""供应链依赖拓扑的行为约束。

关键点（这几条都是"图看起来对、其实错了"的高发区）：
1. 关键路径必须按**累计风险分**选，而不是"最长路径"——长而无风险的链路没有意义；
2. `dependsOn` 解析不到的引用**不能凭空造节点**，只能计数（否则图比真实更完整）；
3. 有环时不能递归爆栈，要按拓扑序拉平并如实报告环；
4. 二进制成分与源码依赖必须画进同一张图（否则"这个 .so 属于哪个组件"永远答不了）。
"""

from opensca_scanner.core.analysis.supply_chain_graph import (
    build_graph,
    coordinate,
    summarize,
)

COMPONENTS = [
    {"bom-ref": "app@1.0.0", "name": "app", "version": "1.0.0", "type": "application"},
    {"purl": "pkg:npm/axios@0.21.1", "name": "axios", "version": "0.21.1", "ecosystem": "npm"},
    {"purl": "pkg:npm/follow-redirects@1.14.0", "name": "follow-redirects", "version": "1.14.0", "ecosystem": "npm"},
    {"name": "safe-lib", "version": "2.0.0", "ecosystem": "npm"},
]

DEPENDENCIES = [
    {"ref": "app@1.0.0", "dependsOn": ["pkg:npm/axios@0.21.1"]},
    {"ref": "pkg:npm/axios@0.21.1", "dependsOn": ["pkg:npm/follow-redirects@1.14.0", "npm:safe-lib@2.0.0"]},
    {"ref": "pkg:npm/axios@0.21.1", "dependsOn": ["pkg:npm/not-present@9.9.9"]},
]

FINDINGS = [
    {"component": "pkg:npm/follow-redirects@1.14.0", "severity": "critical"},
    {"component": "pkg:npm/axios@0.21.1", "severity": "medium"},
]


def test_坐标归一化_purl优先_否则生态加名称加版本():
    assert coordinate({"purl": "pkg:npm/axios@0.21.1"}) == "pkg:npm/axios@0.21.1"
    assert coordinate({"name": "safe-lib", "version": "2.0.0", "ecosystem": "npm"}) == "npm:safe-lib@2.0.0"
    assert coordinate({"name": "only-name"}) == "only-name"
    assert coordinate({}) == ""


def test_显式id优先_用于调用方已定好坐标的场景():
    # Java 侧落库的节点会把坐标写进 id：必须优先采用，否则同一批组件从 SBOM 进来
    # 与从资产表进来会算出不同 id，边就连不到点上
    assert coordinate(
        {"id": "pkg:generic/axios@0.21.1", "name": "axios", "version": "0.21.1"}
    ) == "pkg:generic/axios@0.21.1"
    # 显式 id 为空串时回落到常规规则
    assert coordinate(
        {"id": "  ", "name": "axios", "version": "0.21.1", "ecosystem": "npm"}
    ) == "npm:axios@0.21.1"


def test_建图_节点边与未解析引用():
    graph = build_graph(COMPONENTS, DEPENDENCIES, findings=FINDINGS)

    assert graph["stats"]["nodes"] == 4
    assert graph["stats"]["edges"] == 3
    # 解析不到的依赖只计数，不造节点（否则图看起来比实际更完整）
    assert graph["stats"]["unresolvedDependencies"] == 1
    assert all("not-present" not in node["id"] for node in graph["nodes"])


def test_节点评分按严重级别加权():
    graph = build_graph(COMPONENTS, DEPENDENCIES, findings=FINDINGS)
    by_id = {node["id"]: node for node in graph["nodes"]}

    assert by_id["pkg:npm/follow-redirects@1.14.0"]["score"] == 40.0
    assert by_id["pkg:npm/follow-redirects@1.14.0"]["maxSeverity"] == "critical"
    assert by_id["pkg:npm/axios@0.21.1"]["score"] == 8.0
    assert by_id["npm:safe-lib@2.0.0"]["score"] == 0.0


def test_中文严重级别同样识别():
    graph = build_graph(COMPONENTS, DEPENDENCIES, findings=[{"component": "pkg:npm/axios@0.21.1", "severity": "极危"}])
    by_id = {node["id"]: node for node in graph["nodes"]}

    assert by_id["pkg:npm/axios@0.21.1"]["score"] == 40.0
    assert by_id["pkg:npm/axios@0.21.1"]["maxSeverity"] == "critical"


def test_关键路径取累计风险最高而不是最长():
    graph = build_graph(COMPONENTS, DEPENDENCIES, findings=FINDINGS)

    # app → axios → follow-redirects（0+8+40）优于 app → axios → safe-lib（0+8+0）
    assert graph["criticalPath"] == [
        "app@1.0.0",
        "pkg:npm/axios@0.21.1",
        "pkg:npm/follow-redirects@1.14.0",
    ]
    assert graph["stats"]["maxDepth"] == 2
    assert graph["stats"]["roots"] == 1


def test_有环时不递归爆栈并如实报环():
    graph = build_graph(
        [{"name": "a", "version": "1"}, {"name": "b", "version": "1"}],
        [{"ref": "a@1", "dependsOn": ["b@1"]}, {"ref": "b@1", "dependsOn": ["a@1"]}],
    )

    assert graph["stats"]["cycles"] == 2
    assert graph["stats"]["maxDepth"] == 0
    # 两边都没有风险分：不谎报"关键路径"
    assert graph["criticalPath"] == []


def test_二进制成分进入同一张图():
    graph = build_graph(
        COMPONENTS,
        DEPENDENCIES,
        findings=FINDINGS,
        binary_components=[{"name": "openssl", "version": "1.1.1t", "ecosystem": "system"}],
    )
    by_id = {node["id"]: node for node in graph["nodes"]}

    assert by_id["system:openssl@1.1.1t"]["source"] == "binary"
    assert by_id["pkg:npm/axios@0.21.1"]["source"] == "sca"


def test_组件自带dependsOn也能建边():
    graph = build_graph(
        [
            {"name": "root", "version": "1", "dependsOn": ["leaf@2"]},
            {"name": "leaf", "version": "2"},
        ]
    )

    assert graph["stats"]["edges"] == 1
    assert [edge["to"] for edge in graph["edges"]] == ["leaf@2"]


def test_空输入返回空图():
    graph = build_graph([], [])

    assert graph["nodes"] == []
    assert graph["edges"] == []
    assert graph["criticalPath"] == []
    assert graph["stats"]["nodes"] == 0


def test_报告摘要只列有风险分的节点():
    graph = build_graph(COMPONENTS, DEPENDENCIES, findings=FINDINGS)
    summary = summarize(graph, top_n=5)

    names = [node["name"] for node in summary["topNodes"]]
    assert names[:2] == ["follow-redirects", "axios"]
    assert "safe-lib" not in names  # 0 分不进"Top 风险节点"
    assert [node["name"] for node in summary["criticalPath"]] == ["app", "axios", "follow-redirects"]
