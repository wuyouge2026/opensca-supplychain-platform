package com.opensca.api.finding;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * VEX 附录（HTML）渲染。
 *
 * <p>为什么是独立于扫描报告的一份附录，而不是直接改扫描生成的 DOCX 主报告：
 * 主报告在**扫描时**由扫描服务生成，而 VEX 是**扫描之后**由人在平台上判定的——
 * 两者时间上不可能一致。硬把 VEX 塞回主报告只有两条路：扫描服务回读平台状态（把扫描
 * 耦合到平台），或平台侧重生成整个报告（重复一套渲染）。都不划算。因此平台侧输出一份
 * 可下载、可随交付一起发的附录，口径与主报告并列。
 *
 * <p>口径红线（决策 D-6）：附录**必须同时给出**"含豁免"与"不含豁免"两套数字，
 * 并明确写出"VEX 声明不等于风险消除"，避免附录变成"风险已被清理"的证据。
 *
 * <p>本类是纯函数（输入统计与明细，输出 HTML），便于单测锁定口径文案不被改掉。
 */
public final class VexAppendix {

  private VexAppendix() {}

  /**
   * 渲染附录。
   *
   * @param summary 双口径统计（total/exempted/effective/byStatus）
   * @param rows 逐条 VEX 声明（每项含 title/component_name/component_version/vex_status/
   *     vex_justification/vex_source/vex_updated_by/vex_updated_at）
   * @param actor 生成人
   * @param scopeLabel 范围说明（如"全部项目"/"项目 #12"）
   * @return 完整 HTML 文档
   */
  public static String render(
      Map<String, Object> summary, List<Map<String, Object>> rows, String actor, String scopeLabel) {
    long total = number(summary.get("total"));
    long exempted = number(summary.get("exempted"));
    long effective = number(summary.get("effective"));
    String noiseReduction =
        total == 0 ? "—" : String.format("%.1f%%", exempted * 100.0 / total);

    StringBuilder html = new StringBuilder();
    html.append("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n")
        .append("<title>VEX 附录 · 软件供应链安全评估</title>\n")
        .append("<style>\n")
        .append("body{font-family:'Microsoft YaHei',Arial,sans-serif;margin:32px;color:#1f2937}\n")
        .append("h1{font-size:22px} h2{font-size:16px;margin-top:28px;border-left:4px solid #1677FF;padding-left:8px}\n")
        .append("table{border-collapse:collapse;width:100%;margin-top:8px}\n")
        .append("th,td{border:1px solid #e5e7eb;padding:6px 8px;font-size:13px;text-align:left}\n")
        .append("th{background:#f5f7fa}\n")
        .append(".kpi{margin:16px 0;padding:12px 16px;background:#f6ffed;border:1px solid #b7eb8f;font-size:14px}\n")
        .append(".warn{padding:12px 16px;background:#fff7e6;border:1px solid #ffd591;font-size:13px;line-height:1.7}\n")
        .append(".muted{color:#6b7280;font-size:12px}\n")
        .append("</style>\n</head>\n<body>\n");

    html.append("<h1>VEX（漏洞可利用性）附录</h1>\n");
    html.append("<p class=\"muted\">生成时间：").append(escape(Instant.now().toString()))
        .append("　生成人：").append(escape(actor))
        .append("　范围：").append(escape(scopeLabel)).append("</p>\n");

    html.append("<div class=\"kpi\">")
        .append("风险发现总数 <b>").append(total).append("</b>　｜　")
        .append("不含豁免的有效风险 <b>").append(effective).append("</b>　｜　")
        .append("已声明不受影响（豁免） <b>").append(exempted).append("</b>　｜　")
        .append("降噪率 <b>").append(noiseReduction).append("</b>")
        .append("</div>\n");

    html.append("<p class=\"warn\">")
        .append("本附录依据平台内已登记的 VEX 声明生成。<b>VEX 声明不等于风险已消除</b>——它表示")
        .append("「经评估，该漏洞在本产品中不可利用」，且必须给出理由与责任人；每次变更均写入审计日志。")
        .append("对外交付时请同时引用上表中的<b>两套数字</b>，不要只使用剔除豁免后的结果。")
        .append("</p>\n");

    html.append("<h2>1. 双口径统计</h2>\n<table>\n")
        .append("<tr><th>口径</th><th>数量</th><th>说明</th></tr>\n")
        .append(row("含豁免（全部风险发现）", String.valueOf(total), "不做任何剔除"))
        .append(row("不含豁免（有效风险）", String.valueOf(effective), "已剔除依据 VEX 声明为「不受影响」的条目"))
        .append(row("已声明不受影响", String.valueOf(exempted), "需逐条给出理由与责任人，见第 3 节"))
        .append("</table>\n");

    html.append("<h2>2. 按 VEX 状态细分</h2>\n<table>\n")
        .append("<tr><th>状态</th><th>数量</th></tr>\n");
    Object byStatus = summary.get("byStatus");
    if (byStatus instanceof Map<?, ?> map && !map.isEmpty()) {
      for (Map.Entry<?, ?> entry : map.entrySet()) {
        html.append(row(String.valueOf(entry.getKey()), String.valueOf(entry.getValue()), null));
      }
    } else {
      html.append("<tr><td colspan=\"2\" class=\"muted\">暂无数据</td></tr>\n");
    }
    html.append("</table>\n");

    html.append("<h2>3. 逐条 VEX 声明</h2>\n");
    if (rows.isEmpty()) {
      html.append("<p class=\"muted\">当前范围内没有任何已登记的 VEX 声明（全部为「未判定」，不计入任何豁免）。</p>\n");
    } else {
      html.append("<table>\n<tr><th>#</th><th>漏洞编号/标题</th><th>组件</th><th>状态</th>")
          .append("<th>理由</th><th>来源</th><th>责任人</th><th>更新时间</th></tr>\n");
      for (Map<String, Object> row : rows) {
        html.append("<tr>")
            .append(cell(String.valueOf(row.get("id"))))
            .append(cell(text(row.get("title"))))
            .append(cell(component(row)))
            .append(cell(text(row.get("vex_status"))))
            .append(cell(text(row.get("vex_justification"))))
            .append(cell(text(row.get("vex_source"))))
            .append(cell(text(row.get("vex_updated_by"))))
            .append(cell(text(row.get("vex_updated_at"))))
            .append("</tr>\n");
      }
      html.append("</table>\n");
    }
    html.append("<p class=\"muted\">未在本附录中列出的条目均为「未判定」状态，不计入任何豁免。</p>\n");

    html.append("</body>\n</html>\n");
    return html.toString();
  }

  /** 附录文件名（不含路径）：带时间戳，避免多次生成互相覆盖。 */
  public static String fileName() {
    return "vex-appendix-" + Instant.now().toString().replace(":", "").replace("-", "").substring(0, 15)
        + ".html";
  }

  private static String row(String label, String value, String note) {
    return "<tr>" + cell(label) + cell(value) + cell(note == null ? "" : note) + "</tr>\n";
  }

  private static String cell(String value) {
    return "<td>" + escape(value == null ? "" : value) + "</td>";
  }

  private static String component(Map<String, Object> row) {
    String name = text(row.get("component_name"));
    String version = text(row.get("component_version"));
    return version.isBlank() ? name : name + "@" + version;
  }

  private static long number(Object value) {
    return value instanceof Number number ? number.longValue() : 0L;
  }

  private static String text(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }

  /**
   * HTML 转义。
   *
   * <p>标题与组件名来自扫描结果（可能包含任意文本），不转义就是把不可信内容写进浏览器可渲染的文档。
   */
  private static String escape(String value) {
    if (value == null) {
      return "";
    }
    return value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;");
  }
}
