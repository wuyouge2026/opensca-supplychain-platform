"""供应链依赖拓扑与风险传播分析。

为什么单独一层：平台已有"节点数据"（组件/资产/供应商）与"节点评分"（六维加权），
但缺**拓扑**——`depreach_engine` 里的 graph 是调用图（"漏洞函数是否被调用"），
回答不了"哪个节点风险最高""风险沿哪条链路传导""关键路径是哪条"。
本模块只做图这一件事：建图 → 节点评分 → 关键路径，输入输出都是普通 dict，便于被
扫描服务、报告渲染与平台 API 复用。

输入契约（三种都支持）：
1. CycloneDX 片段：``components[]`` + ``dependencies[]``（平台 SBOM 就是这形状）
2. 简化组件清单：``[{name, version, ecosystem, purl, dependsOn}]``
3. 可选 ``findings``：``[{component, severity}]``，用于节点评分
4. 可选 ``binary_components``：二进制分析产出的成分（带 ``source="binary"``），
   与源码依赖画进同一张图 —— 这样"这个 .so 属于哪个组件"和源码依赖是同一视角。

诚实性约束（为什么不"猜"依赖）：
- 依赖引用（``dependsOn``）解析不到对应组件时**不建节点、不连线**，只计入
  ``stats.unresolvedDependencies``；凭空造节点会让图看起来比实际更完整；
- 存在环时**不递归**，按拓扑序拉平并计入 ``stats.cycles``。
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

#: 严重级别权重（单条漏洞对节点分的贡献）。与 `core/scoring/weights.yaml` 的口径一致：
#: 越靠前的级别权重差距越大，避免"一堆低危"盖过"一个极危"。
DEFAULT_SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 40,
    "high": 20,
    "medium": 8,
    "low": 3,
    "info": 1,
}

#: 中文级别同样识别（平台的 finding.severity 可能是中文）
SEVERITY_ALIAS: dict[str, str] = {
    "极危": "critical",
    "严重": "critical",
    "高危": "high",
    "中危": "medium",
    "低危": "low",
    "信息": "info",
    "安全": "info",
}

MAX_NODE_SCORE = 100.0


@dataclass
class Node:
    """图节点：一个组件坐标 + 它的风险画像。"""

    id: str
    name: str
    version: str
    ecosystem: str = ""
    source: str = "sca"  # sca（源码依赖）/ binary（二进制成分）
    score: float = 0.0
    max_severity: str = ""
    vulnerability_count: int = 0
    flags: list[str] = field(default_factory=list)
    direct: bool = False
    depth: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "source": self.source,
            "score": round(self.score, 1),
            "maxSeverity": self.max_severity,
            "vulnerabilityCount": self.vulnerability_count,
            "flags": list(self.flags),
            "direct": self.direct,
            "depth": self.depth,
        }


def coordinate(component: dict[str, Any]) -> str:
    """把组件归一化成一个稳定坐标（图节点 id）。

    优先用 purl（跨生态唯一，SBOM 里就是它）；没有 purl 时退化为
    ``ecosystem:name@version``；三者都缺时用 name（并保留原样，不编造版本）。
    """
    # 调用方（例如 Java 侧落库的节点）已经定好坐标时直接用：同一批组件从 SBOM 进来
    # 与从资产表进来会算出不同 id，边就连不到点上——坐标必须由数据源统一决定。
    explicit = str(component.get("id") or "").strip()
    if explicit:
        return explicit
    purl = str(component.get("purl") or "").strip()
    if purl:
        return purl
    name = str(component.get("name") or "").strip()
    version = str(component.get("version") or "").strip()
    # 只用 ecosystem：CycloneDX 的 type（application/library）是「组件形态」不是「生态」，
    # 拿它当生态会拼出 application:app@1.0.0 这种误导性坐标。
    ecosystem = str(component.get("ecosystem") or "").strip()
    base = f"{ecosystem}:{name}" if ecosystem else name
    return f"{base}@{version}" if version else base


def _normalize_severity(value: Any) -> str:
    raw = str(value or "").strip().lower()
    return SEVERITY_ALIAS.get(raw, raw)


def _ref_keys(component: dict[str, Any]) -> list[str]:
    """一个组件可能被引用到的所有写法（用于解析 dependsOn）。"""
    keys = [str(component.get("bom-ref") or "").strip(), str(component.get("purl") or "").strip(), coordinate(component)]
    name = str(component.get("name") or "").strip()
    version = str(component.get("version") or "").strip()
    if name and version:
        keys.append(f"{name}@{version}")
    return [k for k in keys if k]


def build_graph(
    components: Iterable[dict[str, Any]],
    dependencies: Iterable[dict[str, Any]] | None = None,
    *,
    findings: Iterable[dict[str, Any]] | None = None,
    binary_components: Iterable[dict[str, Any]] | None = None,
    severity_weights: dict[str, int] | None = None,
) -> dict[str, Any]:
    """建图 + 节点评分 + 关键路径。

    Args:
        components: 组件清单（CycloneDX components 或简化结构）
        dependencies: 依赖关系（CycloneDX dependencies：``[{ref, dependsOn: [...]}]``）；
            为空时尝试用组件的 ``dependsOn`` 字段
        findings: 漏洞发现（``[{component, severity}]``），用于节点评分
        binary_components: 二进制成分（可选），带 ``source="binary"`` 进入同一张图
        severity_weights: 覆盖默认严重级别权重

    Returns:
        ``{"nodes": [...], "edges": [...], "criticalPath": [...], "stats": {...}}``
    """
    weights = dict(DEFAULT_SEVERITY_WEIGHTS)
    if severity_weights:
        weights.update({_normalize_severity(k): v for k, v in severity_weights.items()})

    nodes: dict[str, Node] = {}
    ref_to_id: dict[str, str] = {}
    declared_edges: list[tuple[str, str]] = []

    def add_component(component: dict[str, Any], default_source: str) -> str | None:
        node_id = coordinate(component)
        if not node_id:
            return None
        node = nodes.get(node_id)
        if node is None:
            node = Node(
                id=node_id,
                name=str(component.get("name") or node_id),
                version=str(component.get("version") or ""),
                ecosystem=str(component.get("ecosystem") or ""),
                source=str(component.get("source") or default_source),
                direct=bool(component.get("direct", False)),
                flags=list(component.get("flags") or []),
            )
            nodes[node_id] = node
        for key in _ref_keys(component):
            ref_to_id.setdefault(key, node_id)
        return node_id

    for component in components or []:
        add_component(dict(component), "sca")
    for component in binary_components or []:
        payload = dict(component)
        payload.setdefault("source", "binary")
        add_component(payload, "binary")

    # 依赖边：显式 dependencies 优先，其次组件自带的 dependsOn
    edges: list[tuple[str, str]] = []
    unresolved = 0
    raw_dependencies = list(dependencies or [])
    if not raw_dependencies:
        for component in list(components or []) + list(binary_components or []):
            ref = coordinate(component)
            for target in (component.get("dependsOn") or []):
                raw_dependencies.append({"ref": ref, "dependsOn": [target]})

    for entry in raw_dependencies:
        if not isinstance(entry, dict):
            continue
        source_ref = str(entry.get("ref") or "").strip()
        source_id = ref_to_id.get(source_ref)
        for target_ref in entry.get("dependsOn") or []:
            target_key = str(target_ref or "").strip()
            target_id = ref_to_id.get(target_key)
            if source_id and target_id and source_id != target_id:
                edges.append((source_id, target_id))
            elif target_key and target_id is None:
                unresolved += 1
    declared_edges = edges

    # 评分：按组件聚合发现
    findings_by_id: dict[str, list[str]] = {}
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        key = str(finding.get("component") or finding.get("component_name") or "").strip()
        if not key:
            continue
        # 只解析一次：既可能是节点 id（purl），也可能是被引用过的别名。
        # 曾经写成「两个候选都试一遍」，同一条发现被计两次 → 分数翻倍。
        resolved = key if key in nodes else ref_to_id.get(key)
        if not resolved or resolved not in nodes:
            continue
        findings_by_id.setdefault(resolved, []).append(_normalize_severity(finding.get("severity")) or "info")

    order = list(weights.keys())
    for node_id, node in nodes.items():
        severities = findings_by_id.get(node_id, [])
        node.vulnerability_count = len(severities)
        node.score = min(MAX_NODE_SCORE, float(sum(weights.get(s, weights.get("info", 1)) for s in severities)))
        if severities:
            node.max_severity = min(
                severities, key=lambda s: order.index(s) if s in order else len(order)
            )

    depth, cycles = _depths_and_cycles(nodes, declared_edges)
    for node_id, value in depth.items():
        nodes[node_id].depth = value

    critical_path = _critical_path(nodes, declared_edges)
    return {
        "nodes": [node.to_dict() for node in nodes.values()],
        "edges": [{"from": source, "to": target} for source, target in declared_edges],
        "criticalPath": critical_path,
        "stats": {
            "nodes": len(nodes),
            "edges": len(declared_edges),
            "maxDepth": max(depth.values()) if depth else 0,
            "roots": sum(1 for node in nodes.values() if node.depth == 0),
            "unresolvedDependencies": unresolved,
            "cycles": cycles,
        },
    }


def _adjacency(
    nodes: dict[str, Node], edges: list[tuple[str, str]]
) -> tuple[dict[str, list[str]], dict[str, int]]:
    """邻接表 + 入度（只保留两端都存在的边）。"""
    adjacency: dict[str, list[str]] = {node_id: [] for node_id in nodes}
    indegree: dict[str, int] = {node_id: 0 for node_id in nodes}
    for source, target in edges:
        if source in nodes and target in nodes:
            adjacency[source].append(target)
            indegree[target] += 1
    return adjacency, indegree


def _depths_and_cycles(
    nodes: dict[str, Node], edges: list[tuple[str, str]]
) -> tuple[dict[str, int], int]:
    """按 Kahn 拓扑序计算深度；剩余未排序节点即为环的一部分（不递归、不死循环）。"""
    adjacency, indegree = _adjacency(nodes, edges)
    depth = {node_id: 0 for node_id in nodes}
    queue = [node_id for node_id, degree in indegree.items() if degree == 0]
    visited = 0
    while queue:
        current = queue.pop(0)
        visited += 1
        for target in adjacency[current]:
            depth[target] = max(depth[target], depth[current] + 1)
            indegree[target] -= 1
            if indegree[target] == 0:
                queue.append(target)
    cycles = len(nodes) - visited
    return depth, cycles


def _critical_path(nodes: dict[str, Node], edges: list[tuple[str, str]]) -> list[str]:
    """最高累计风险的路径（根 → 叶），按拓扑序做一次 DP。

    为什么是"累计分最大"而不是"最长"：拓扑的价值是回答"风险沿哪条链路传导"，
    一条很长的全零分链路没有意义。
    """
    if not nodes:
        return []
    adjacency, indegree = _adjacency(nodes, edges)
    best: dict[str, tuple[float, list[str]]] = {node_id: (nodes[node_id].score, [node_id]) for node_id in nodes}
    queue = [node_id for node_id, degree in indegree.items() if degree == 0]
    working = dict(indegree)
    while queue:
        current = queue.pop(0)
        for target in adjacency[current]:
            candidate = best[current][0] + nodes[target].score
            current_path = best[current][1]
            # 同分时保留更长的路径：风险沿链路传导的过程本身就是结论的一部分，
            # 只因父节点 0 分就截断链路，会让人看不到「从哪个根传过来」。
            if candidate > best[target][0] or (
                candidate == best[target][0] and len(current_path) + 1 > len(best[target][1])
            ):
                best[target] = (candidate, current_path + [target])
            working[target] -= 1
            if working[target] == 0:
                queue.append(target)
    if not best:
        return []
    _, path = max(best.values(), key=lambda item: item[0])
    # 只有单节点且无分值时，不谎报"关键路径"
    return path if len(path) > 1 or (path and nodes[path[0]].score > 0) else []


def summarize(graph: dict[str, Any], top_n: int = 5) -> dict[str, Any]:
    """给报告用的文字版摘要（T4 报告章节直接消费它，避免报告侧再算一遍）。"""
    nodes = sorted(graph.get("nodes", []), key=lambda item: item.get("score", 0), reverse=True)
    path_ids = graph.get("criticalPath") or []
    by_id = {node["id"]: node for node in graph.get("nodes", [])}
    return {
        "stats": graph.get("stats", {}),
        "topNodes": [
            {"id": node["id"], "name": node["name"], "version": node["version"],
             "score": node["score"], "maxSeverity": node["maxSeverity"], "source": node["source"]}
            for node in nodes[:top_n]
            if node.get("score", 0) > 0
        ],
        "criticalPath": [
            {"id": node_id, "name": by_id.get(node_id, {}).get("name", node_id),
             "score": by_id.get(node_id, {}).get("score", 0)}
            for node_id in path_ids
        ],
    }
