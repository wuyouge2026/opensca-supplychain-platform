package com.opensca.api.graph;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * 供应链拓扑附录渲染测试。
 *
 * <p>锁定的是"口径文案"而不只是"有没有渲染"：数据不完整时必须写明原因，
 * 否则孤立节点会被读成"这个项目没有依赖风险"。同时锁定 HTML 转义（组件名来自扫描结果）。
 */
class TopologyAppendixTest {

  private static Map<String, Object> graph(
      List<Map<String, Object>> nodes,
      List<Map<String, Object>> edges,
      List<String> criticalPath,
      Map<String, Object> summary,
      String notice) {
    Map<String, Object> graph = new LinkedHashMap<>();
    graph.put("projectName", "演示项目");
    graph.put("scanTaskId", 42L);
    graph.put("nodes", nodes);
    graph.put("edges", edges);
    graph.put("criticalPath", criticalPath);
    graph.put("summary", summary);
    graph.put("notice", notice);
    Map<String, Object> stats = new LinkedHashMap<>();
    stats.put("nodes", nodes.size());
    stats.put("edges", edges.size());
    stats.put("maxDepth", 3);
    stats.put("unresolvedDependencies", 1);
    stats.put("cycles", 0);
    graph.put("stats", stats);
    return graph;
  }

  private static Map<String, Object> node(String id, String name, String version, int score) {
    Map<String, Object> node = new LinkedHashMap<>();
    node.put("id", id);
    node.put("name", name);
    node.put("version", version);
    node.put("ecosystem", "npm");
    node.put("score", score);
    node.put("maxSeverity", "HIGH");
    node.put("vulnerabilityCount", 2);
    node.put("source", "dependency");
    return node;
  }

  @Test
  void render_正常图_输出关键路径与Top节点与统计() {
    Map<String, Object> a = node("pkg:npm/a@1.0.0", "a", "1.0.0", 80);
    Map<String, Object> b = node("pkg:npm/b@2.0.0", "b", "2.0.0", 30);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("topNodes", List.of(a, b));
    String html =
        TopologyAppendix.render(
            graph(
                List.of(a, b),
                List.of(Map.of("from", "pkg:npm/a@1.0.0", "to", "pkg:npm/b@2.0.0")),
                List.of("pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0"),
                summary,
                ""),
            "admin");

    assertTrue(html.contains("供应链依赖拓扑附录"), "应含标题");
    assertTrue(html.contains("关键路径"), "应含关键路径章节");
    assertTrue(html.contains("<b>→</b>"), "关键路径应给出链路箭头");
    assertTrue(html.contains("Top 风险节点"), "应含 Top 节点章节");
    assertTrue(html.contains("累计风险分最高"), "应写明关键路径口径");
    assertTrue(html.contains("最大深度 <b>3</b>"), "应含统计数字");
    assertTrue(html.contains("依赖边 <b>1</b>"), "应含边数");
  }

  @Test
  void render_无依赖边_写明不能据此判断依赖风险() {
    Map<String, Object> a = node("pkg:npm/a@1.0.0", "a", "1.0.0", 0);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("topNodes", List.of());
    String html =
        TopologyAppendix.render(
            graph(List.of(a), List.of(), List.of("pkg:npm/a@1.0.0"), summary, "SBOM 未提供依赖关系"),
            "admin");

    assertTrue(html.contains("没有依赖边"), "应说明没有依赖边");
    assertTrue(html.contains("不能据此判断依赖风险"), "应给出使用限制");
    assertTrue(html.contains("数据完整性提示"), "有 notice 时应显示提示块");
    assertTrue(html.contains("SBOM 未提供依赖关系"), "notice 原文应保留");
    assertTrue(html.contains("没有可用关键路径"), "无路径时给出说明而非空白");
  }

  @Test
  void render_空图_提示先完成一次能产出SBOM的扫描() {
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("topNodes", List.of());
    String html =
        TopologyAppendix.render(graph(List.of(), List.of(), List.of(), summary, ""), "admin");

    assertTrue(html.contains("需要先完成一次能产出 SBOM 的扫描"), "应给出下一步动作");
    assertFalse(html.contains("数据完整性提示"), "无 notice 时不应出现空提示块");
  }

  @Test
  void render_组件名含HTML_被转义() {
    Map<String, Object> evil = node("pkg:npm/x@1.0.0", "<img src=x onerror=alert(1)>", "1.0.0", 10);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("topNodes", List.of(evil));
    String html =
        TopologyAppendix.render(
            graph(List.of(evil), List.of(), List.of("pkg:npm/x@1.0.0"), summary,
                "<b>notice</b>"),
            "admin");

    assertFalse(html.contains("<img src=x onerror=alert(1)>"), "组件名必须转义");
    assertTrue(html.contains("&lt;img src=x onerror=alert(1)&gt;"), "应输出转义后的文本");
    assertFalse(html.contains("<b>notice</b>"), "notice 也必须转义");
  }

  @Test
  void fileName_以html结尾且含时间戳() {
    String name = TopologyAppendix.fileName();
    assertTrue(name.startsWith("supply-chain-topology-"), "文件名应可识别: " + name);
    assertTrue(name.endsWith(".html"), "应为 html: " + name);
  }
}
