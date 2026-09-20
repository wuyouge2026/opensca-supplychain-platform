package com.opensca.api.license;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * 许可证义务与结论附录渲染。
 *
 * <p>锁的是"不能让读者误会"：必须同时出现通过/需审查/拒绝三个数字、未声明许可证数量，
 * 以及判定口径；空清单也要有明确文案而不是留白。转义同样是红线（组件名来自扫描产物）。
 */
class LicenseObligationAppendixTest {

  private static Map<String, Object> summary(int total, int allow, int review, int deny, int undeclared) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("total", total);
    map.put("allow", allow);
    map.put("review", review);
    map.put("deny", deny);
    map.put("undeclared", undeclared);
    map.put("policyCount", 3);
    map.put("hasFallback", true);
    return map;
  }

  private static Map<String, Object> row(String name, String license, String action, String rule, String obligation, String reason) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("name", name);
    map.put("version", "1.0.0");
    map.put("license", license);
    map.put("action", action);
    map.put("matchedRule", rule);
    map.put("obligation", obligation);
    map.put("reason", reason);
    return map;
  }

  private static Map<String, Object> evaluation(
      Map<String, Object> summary, List<Map<String, Object>> components, String notice) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("summary", summary);
    map.put("components", components);
    map.put("notice", notice);
    return map;
  }

  @Test
  void 渲染_三类结论与口径说明齐备() {
    String html =
        LicenseObligationAppendix.render(
            evaluation(
                summary(3, 1, 1, 1, 1),
                List.of(
                    row("axios", "MIT", "ALLOW", "MIT", "保留版权与许可证文本", "命中规则 MIT"),
                    row("left-pad", "", "REVIEW", "*", "未声明许可证一律人工审查", "组件未声明许可证"),
                    row("svc", "AGPL-3.0-only", "DENY", "AGPL-3.0-only", "网络服务即触发开源义务", "命中规则 AGPL-3.0-only")),
                "3 个组件未声明许可证，已按「需审查」处理"),
            "ft-01-React",
            "admin");

    assertThat(html).contains("许可证义务与结论附录");
    assertThat(html).contains("通过 <b class=\"allow\">1</b>");
    assertThat(html).contains("需审查 <b class=\"review\">1</b>");
    assertThat(html).contains("拒绝 <b class=\"deny\">1</b>");
    assertThat(html).contains("未声明许可证 <b>1</b>");
    assertThat(html).contains("拒绝明细");
    assertThat(html).contains("网络服务即触发开源义务");
    assertThat(html).contains("判定提示");
    assertThat(html).contains("判定口径");
    assertThat(html).contains("绝不默认通过");
    assertThat(html).contains("生成人：admin");
  }

  @Test
  void 渲染_无拒绝时说明不等于全部可用() {
    String html =
        LicenseObligationAppendix.render(
            evaluation(
                summary(1, 1, 0, 0, 0),
                List.of(row("axios", "MIT", "ALLOW", "MIT", "保留版权", "命中规则 MIT")),
                ""),
            "p",
            "admin");

    assertThat(html).contains("没有被判为拒绝的组件");
    assertThat(html).contains("这不等于全部可用");
    // notice 为空时不渲染空提示块
    assertThat(html).doesNotContain("判定提示：");
  }

  @Test
  void 渲染_空项目_给出可读文案而不是空白() {
    String html =
        LicenseObligationAppendix.render(
            evaluation(summary(0, 0, 0, 0, 0), List.of(), "当前租户尚未配置任何许可证策略"), "p", "admin");

    assertThat(html).contains("没有被判为拒绝的组件");
    assertThat(html).contains("没有被判为需审查的组件");
    assertThat(html).contains("没有通过判定的组件");
    assertThat(html).contains("尚未配置任何许可证策略");
  }

  @Test
  void 渲染_组件名含HTML_被转义() {
    String html =
        LicenseObligationAppendix.render(
            evaluation(
                summary(1, 0, 0, 1, 0),
                List.of(
                    row("<img src=x onerror=alert(1)>", "AGPL-3.0-only", "DENY", "AGPL-3.0-only",
                        "<b>义务</b>", "<script>理由</script>")),
                ""),
            "p",
            "admin");

    assertThat(html).doesNotContain("<img src=x onerror=alert(1)>");
    assertThat(html).doesNotContain("<script>理由</script>");
    assertThat(html).doesNotContain("<b>义务</b>");
    assertThat(html).contains("&lt;img src=x onerror=alert(1)&gt;");
  }

  @Test
  void 文件名_以html结尾且可识别() {
    String name = LicenseObligationAppendix.fileName();
    assertThat(name).startsWith("license-obligations-").endsWith(".html");
  }
}
