package com.opensca.api.license;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * 许可证义务与结论附录（HTML）。
 *
 * <p>为什么单独成附录：判定结果随**策略变化**而变（今天 ALLOW 的许可证明天可能被组织改成 DENY），
 * 而扫描主报告在扫描时就固化了。附录可以随时按当前策略重新导出，且会写明生成时间与
 * "当时的策略条数"，避免拿旧结论当现行口径。
 *
 * <p>三条必须出现在附录里的东西（缺一条就等于误导读者）：
 * <ol>
 *   <li>**结论分布**（通过/需审查/拒绝）——只列被拒的会让人以为其余都通过了；
 *   <li>**未声明许可证的数量**——不写就等于把"没数据"混进"通过"；
 *   <li>**判定口径**（未命中策略一律需审查、OR/AND 的合并规则）——否则结论不可复核。
 * </ol>
 *
 * <p>纯函数（输入判定结果，输出 HTML），便于单测锁定文案与转义。
 */
public final class LicenseObligationAppendix {

  private LicenseObligationAppendix() {}

  /**
   * 渲染附录。
   *
   * @param evaluation {@code LicensePolicyService.evaluate(...)} 的返回结构
   * @param projectName 项目名（可为空）
   * @param actor 生成人
   */
  public static String render(Map<String, Object> evaluation, String projectName, String actor) {
    Map<String, Object> summary = mapOf(evaluation.get("summary"));
    List<Map<String, Object>> components = mapsOf(evaluation.get("components"));
    String notice = text(evaluation.get("notice"));

    StringBuilder html = new StringBuilder();
    html.append("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n")
        .append("<title>许可证义务与结论附录 · 软件供应链安全评估</title>\n")
        .append("<style>\n")
        .append("body{font-family:'Microsoft YaHei',Arial,sans-serif;margin:32px;color:#1f2937}\n")
        .append("h1{font-size:22px} h2{font-size:16px;margin-top:28px;border-left:4px solid #1677FF;padding-left:8px}\n")
        .append("table{border-collapse:collapse;width:100%;margin-top:8px}\n")
        .append("th,td{border:1px solid #e5e7eb;padding:6px 8px;font-size:13px;text-align:left;vertical-align:top}\n")
        .append("th{background:#f5f7fa}\n")
        .append(".kpi{margin:16px 0;padding:12px 16px;background:#e6f7ff;border:1px solid #91d5ff;font-size:14px}\n")
        .append(".warn{padding:12px 16px;background:#fff7e6;border:1px solid #ffd591;font-size:13px;line-height:1.7}\n")
        .append(".deny{color:#cf1322;font-weight:600} .review{color:#d46b08} .allow{color:#389e0d}\n")
        .append(".muted{color:#6b7280;font-size:12px;line-height:1.8}\n")
        .append("</style>\n</head>\n<body>\n");

    html.append("<h1>许可证义务与结论附录</h1>\n");
    html.append("<p class=\"muted\">生成时间：").append(escape(Instant.now().toString()))
        .append("　生成人：").append(escape(actor))
        .append("　项目：").append(escape(projectName == null || projectName.isBlank() ? "（未指定）" : projectName))
        .append("　策略条数：").append(escape(text(summary.get("policyCount"))))
        .append("　兜底规则：").append(Boolean.TRUE.equals(summary.get("hasFallback")) ? "已配置" : "未配置")
        .append("</p>\n");

    html.append("<div class=\"kpi\">")
        .append("组件 <b>").append(escape(text(summary.get("total")))).append("</b>　｜　")
        .append("通过 <b class=\"allow\">").append(escape(text(summary.get("allow")))).append("</b>　｜　")
        .append("需审查 <b class=\"review\">").append(escape(text(summary.get("review")))).append("</b>　｜　")
        .append("拒绝 <b class=\"deny\">").append(escape(text(summary.get("deny")))).append("</b>　｜　")
        .append("未声明许可证 <b>").append(escape(text(summary.get("undeclared")))).append("</b>")
        .append("</div>\n");

    if (!notice.isBlank()) {
      html.append("<p class=\"warn\">判定提示：").append(escape(notice))
          .append("</p>\n");
    }

    List<Map<String, Object>> denied = components.stream()
        .filter(row -> "DENY".equals(text(row.get("action"))))
        .toList();
    html.append("<h2>1. 拒绝明细（需整改或替换）</h2>\n");
    if (denied.isEmpty()) {
      html.append("<p class=\"muted\">按当前策略没有被判为拒绝的组件。"
          + "注意：这不等于全部可用，仍需查看「需审查」清单。</p>\n");
    } else {
      html.append("<table>\n<tr><th>组件</th><th>版本</th><th>许可证</th><th>命中规则</th><th>义务 / 理由</th></tr>\n");
      for (Map<String, Object> row : denied) {
        html.append("<tr>")
            .append(cell(text(row.get("name"))))
            .append(cell(text(row.get("version"))))
            .append(cell(text(row.get("license"))))
            .append(cell(text(row.get("matchedRule"))))
            .append(cell(joinObligation(row)))
            .append("</tr>\n");
      }
      html.append("</table>\n");
    }

    List<Map<String, Object>> review = components.stream()
        .filter(row -> "REVIEW".equals(text(row.get("action"))))
        .toList();
    html.append("<h2>2. 需审查清单</h2>\n");
    if (review.isEmpty()) {
      html.append("<p class=\"muted\">没有被判为需审查的组件。</p>\n");
    } else {
      html.append("<table>\n<tr><th>组件</th><th>版本</th><th>许可证</th><th>命中规则</th><th>义务 / 理由</th></tr>\n");
      for (Map<String, Object> row : review) {
        html.append("<tr>")
            .append(cell(text(row.get("name"))))
            .append(cell(text(row.get("version"))))
            .append(cell(text(row.get("license"))))
            .append(cell(text(row.get("matchedRule"))))
            .append(cell(joinObligation(row)))
            .append("</tr>\n");
      }
      html.append("</table>\n");
    }

    List<Map<String, Object>> allowed = components.stream()
        .filter(row -> "ALLOW".equals(text(row.get("action"))))
        .toList();
    html.append("<h2>3. 通过清单（含义务）</h2>\n");
    if (allowed.isEmpty()) {
      html.append("<p class=\"muted\">没有通过判定的组件。</p>\n");
    } else {
      html.append("<table>\n<tr><th>组件</th><th>版本</th><th>许可证</th><th>命中规则</th><th>需履行的义务</th></tr>\n");
      for (Map<String, Object> row : allowed) {
        html.append("<tr>")
            .append(cell(text(row.get("name"))))
            .append(cell(text(row.get("version"))))
            .append(cell(text(row.get("license"))))
            .append(cell(text(row.get("matchedRule"))))
            .append(cell(text(row.get("obligation"))))
            .append("</tr>\n");
      }
      html.append("</table>\n");
      html.append("<p class=\"muted\">通过判定只代表「符合当前组织策略」，不解除许可证本身要求保留的"
          + "版权声明、许可证文本与 NOTICE 等义务。</p>\n");
    }

    html.append("<h2>4. 判定口径（复核用）</h2>\n");
    html.append("<p class=\"muted\">")
        .append("① 组件未声明许可证 → 需审查（不猜许可证，也不当作无许可证）；<br>")
        .append("② 未命中任何策略规则且未配置兜底规则（*）→ 需审查，<b>绝不默认通过</b>；<br>")
        .append("③ 双许可表达式 <code>A OR B</code> 取<b>较宽松</b>的一项（被许可方有选择权）；")
        .append("<code>A AND B</code> 取<b>较严格</b>的一项；<br>")
        .append("④ 表达式无法可靠解析（括号不配对等）→ 需审查；<br>")
        .append("⑤ 例外条款 <code>WITH</code> 不改变动作，只记录在理由中；<br>")
        .append("⑥ 每条拒绝结论都可追溯到「命中规则」，不可解释的拒绝不作为结论输出。")
        .append("</p>\n");

    html.append("</body>\n</html>\n");
    return html.toString();
  }

  /** 附录文件名（带时间戳，便于多轮导出并存）。 */
  public static String fileName() {
    return "license-obligations-"
        + Instant.now().toString().replace(":", "").replace("-", "").substring(0, 15)
        + ".html";
  }

  private static String joinObligation(Map<String, Object> row) {
    String obligation = text(row.get("obligation"));
    String reason = text(row.get("reason"));
    if (obligation.isEmpty()) {
      return "（未登记义务说明）　" + reason;
    }
    return obligation + "　" + reason;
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

  /** HTML 转义：组件名/许可证串来自扫描产物，附录是可被浏览器打开的交付物。 */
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