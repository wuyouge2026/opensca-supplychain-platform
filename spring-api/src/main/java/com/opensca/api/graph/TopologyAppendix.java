package com.opensca.api.graph;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * 供应链拓扑附录（HTML）渲染。
 *
 * <p>为什么是独立附录，而不是往扫描生成的主报告里塞一节：主报告由扫描服务在**扫描时**
 * 生成，而依赖拓扑是「扫描回调落库 → 平台按需计算」的产物（还包含事后判定），两者时间
 * 上不可能一致。与 VEX 附录同一取舍：平台侧输出一份可随交付一起发的附录，口径与主报告并列。
 *
 * <p>口径红线：拓扑的价值在于"风险沿哪条链路传导"。附录必须
 * ① 给出关键路径与 Top 风险节点；② 数据不完整时**原样写明原因**（如"无依赖边，只能显示孤立节点"），
 * 绝不能让人把一张孤立节点图读成"这个项目很干净"。
 *
 * <p>纯函数（输入图数据，输出 HTML），便于单测锁定口径文案。
 */
public final class TopologyAppendix {

  private TopologyAppendix() {}

  /**
   * 渲染附录。
   *
   * @param graph 平台图接口返回的图数据（nodes/edges/criticalPath/stats/summary/notice）
   * @param actor 生成人
   * @return 完整 HTML 文档
   */
  public static String render(Map<String, Object> graph, String actor) {
    Map<String, Object> stats = mapOf(graph.get("stats"));
    List<Map<String, Object>> nodes = mapsOf(graph.get("nodes"));
    List<Map<String, Object>> edges = mapsOf(graph.get("edges"));
    List<String> path = stringsOf(graph.get("criticalPath"));
    Map<String, Object> summary = mapOf(graph.get("summary"));
    List<Map<String, Object>> topNodes = mapsOf(summary.get("topNodes"));
    String notice = text(graph.get("notice"));

    Map<String, Map<String, Object>> byId = new java.util.LinkedHashMap<>();
    for (Map<String, Object> node : nodes) {
      byId.put(text(node.get("id")), node);
    }

    StringBuilder html = new StringBuilder();
    html.append("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n")
        .append("<title>供应链拓扑附录 · 软件供应链安全评估</title>\n")
        .append("<style>\n")
        .append("body{font-family:'Microsoft YaHei',Arial,sans-serif;margin:32px;color:#1f2937}\n")
        .append("h1{font-size:22px} h2{font-size:16px;margin-top:28px;border-left:4px solid #1677FF;padding-left:8px}\n")
        .append("table{border-collapse:collapse;width:100%;margin-top:8px}\n")
        .append("th,td{border:1px solid #e5e7eb;padding:6px 8px;font-size:13px;text-align:left}\n")
        .append("th{background:#f5f7fa}\n")
        .append(".kpi{margin:16px 0;padding:12px 16px;background:#e6f7ff;border:1px solid #91d5ff;font-size:14px}\n")
        .append(".warn{padding:12px 16px;background:#fff7e6;border:1px solid #ffd591;font-size:13px;line-height:1.7}\n")
        .append(".path{font-size:14px;line-height:1.9;word-break:break-all}\n")
        .append(".muted{color:#6b7280;font-size:12px}\n")
        .append("</style>\n</head>\n<body>\n");

    html.append("<h1>供应链依赖拓扑附录</h1>\n");
    html.append("<p class=\"muted\">生成时间：").append(escape(Instant.now().toString()))
        .append("　生成人：").append(escape(actor))
        .append("　项目：").append(escape(text(graph.get("projectName"))))
        .append("　数据来源扫描任务：").append(escape(text(graph.get("scanTaskId"))))
        .append("</p>\n");

    html.append("<div class=\"kpi\">")
        .append("节点 <b>").append(text(stats.get("nodes"))).append("</b>　｜　")
        .append("依赖边 <b>").append(text(stats.get("edges"))).append("</b>　｜　")
        .append("最大深度 <b>").append(text(stats.get("maxDepth"))).append("</b>　｜　")
        .append("未解析引用 <b>").append(text(stats.get("unresolvedDependencies"))).append("</b>　｜　")
        .append("环 <b>").append(text(stats.get("cycles"))).append("</b>")
        .append("</div>\n");

    if (!notice.isBlank()) {
      html.append("<p class=\"warn\">数据完整性提示：").append(escape(notice))
          .append("　——本附录在数据不完整时<b>不作推断</b>，请按上述范围谨慎使用。</p>\n");
    }

    html.append("<h2>1. 关键路径（风险沿链路传导）</h2>\n");
    if (path.size() > 1) {
      StringBuilder chain = new StringBuilder();
      for (int i = 0; i < path.size(); i++) {
        String nodeId = path.get(i);
        Map<String, Object> node = byId.getOrDefault(nodeId, Map.of());
        if (i > 0) {
          chain.append(" <b>→</b> ");
        }
        chain.append(escape(text(node.getOrDefault("name", nodeId))))
            .append("<span class=\"muted\">(分 ").append(escape(text(node.get("score")))).append(")</span>");
      }
      html.append("<p class=\"path\">").append(chain).append("</p>\n");
      html.append("<p class=\"muted\">口径：关键路径取「累计风险分最高」的路径，而不是最长的路径。</p>\n");
    } else {
      html.append("<p class=\"muted\">当前范围内没有可用关键路径（需要有依赖边，且路径上至少一个节点带风险分）。</p>\n");
    }

    html.append("<h2>2. Top 风险节点</h2>\n");
    if (topNodes.isEmpty()) {
      html.append("<p class=\"muted\">范围内没有带风险分的节点。</p>\n");
    } else {
      html.append("<table>\n<tr><th>组件</th><th>版本</th><th>风险分</th><th>最高级别</th><th>来源</th></tr>\n");
      for (Map<String, Object> node : topNodes) {
        html.append("<tr>")
            .append(cell(text(node.get("name"))))
            .append(cell(text(node.get("version"))))
            .append(cell(text(node.get("score"))))
            .append(cell(text(node.get("maxSeverity"))))
            .append(cell("binary".equals(text(node.get("source"))) ? "二进制成分" : "依赖"))
            .append("</tr>\n");
      }
      html.append("</table>\n");
    }

    html.append("<h2>3. 依赖边明细</h2>\n");
    if (edges.isEmpty()) {
      html.append("<p class=\"muted\">没有依赖边（SBOM 未提供依赖关系）。此时上图只有孤立节点，不能据此判断依赖风险。</p>\n");
    } else {
      html.append("<table>\n<tr><th>上游</th><th>下游</th></tr>\n");
      for (Map<String, Object> edge : edges) {
        html.append("<tr>")
            .append(cell(text(edge.get("from"))))
            .append(cell(text(edge.get("to"))))
            .append("</tr>\n");
      }
      html.append("</table>\n");
    }

    html.append("<h2>4. 节点清单</h2>\n");
    if (nodes.isEmpty()) {
      html.append("<p class=\"muted\">当前范围内没有节点数据：需要先完成一次能产出 SBOM 的扫描。</p>\n");
    } else {
      html.append("<table>\n<tr><th>组件</th><th>版本</th><th>生态</th><th>风险分</th><th>发现数</th><th>来源</th></tr>\n");
      for (Map<String, Object> node : nodes) {
        html.append("<tr>")
            .append(cell(text(node.get("name"))))
            .append(cell(text(node.get("version"))))
            .append(cell(text(node.get("ecosystem"))))
            .append(cell(text(node.get("score"))))
            .append(cell(text(node.get("vulnerabilityCount"))))
            .append(cell("binary".equals(text(node.get("source"))) ? "二进制成分" : "依赖"))
            .append("</tr>\n");
      }
      html.append("</table>\n");
    }

    html.append("</body>\n</html>\n");
    return html.toString();
  }

  /** 附录文件名（带时间戳，避免多次生成互相覆盖）。 */
  public static String fileName() {
    return "supply-chain-topology-"
        + Instant.now().toString().replace(":", "").replace("-", "").substring(0, 15)
        + ".html";
  }

  private static String cell(String value) {
    return "<td>" + escape(value == null ? "" : value) + "</td>";
  }

  private static String text(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> mapOf(Object value) {
    return value instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> mapsOf(Object value) {
    List<Map<String, Object>> result = new java.util.ArrayList<>();
    if (value instanceof List<?> list) {
      for (Object item : list) {
        if (item instanceof Map<?, ?> map) {
          result.add((Map<String, Object>) map);
        }
      }
    }
    return result;
  }

  private static List<String> stringsOf(Object value) {
    List<String> result = new java.util.ArrayList<>();
    if (value instanceof List<?> list) {
      for (Object item : list) {
        result.add(String.valueOf(item));
      }
    }
    return result;
  }

  /** HTML 转义：组件名/路径来自扫描结果，属不可信文本，附录是浏览器可渲染文档。 */
  private static String escape(String value) {
    if (value == null) {
      return "";
    }
    return value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;");
  }
}
