package com.opensca.api.license;

import static org.assertj.core.api.Assertions.assertThat;

import com.opensca.api.license.LicensePolicyService.EvaluationRow;
import com.opensca.api.license.LicensePolicyService.PolicyRow;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * 许可证策略判定口径。
 *
 * <p>这些用例锁的是"误判比漏判更糟"：DENY 必须能说出命中哪条规则、义务是什么；
 * 没命中规则或没声明许可证一律 REVIEW（绝不能默认放行）。
 */
class LicensePolicyServiceTest {

  private static Map<String, Object> asset(String name, String version, String license) {
    Map<String, Object> map = new LinkedHashMap<>();
    map.put("id", 7L);
    map.put("name", name);
    map.put("version", version);
    map.put("ecosystem", "npm");
    map.put("purl", "pkg:npm/" + name + "@" + version);
    map.put("license", license);
    return map;
  }

  private static PolicyRow policy(String id, LicenseAction action, String obligation) {
    return new PolicyRow(id, action, obligation, null, "admin");
  }

  private static Map<String, PolicyRow> policies(PolicyRow... rows) {
    Map<String, PolicyRow> map = new LinkedHashMap<>();
    for (PolicyRow row : rows) {
      map.put(row.licenseId().toLowerCase(java.util.Locale.ROOT), row);
    }
    return map;
  }

  @Test
  void 未声明许可证_判为需审查且说明不猜许可证() {
    EvaluationRow row =
        LicensePolicyService.evaluateOne(
            asset("left-pad", "1.0.0", ""),
            "",
            policies(policy("*", LicenseAction.REVIEW, "未在策略中声明的许可证一律人工审查")));

    assertThat(row.action()).isEqualTo(LicenseAction.REVIEW);
    assertThat(row.matchedRule()).isEqualTo("*");
    assertThat(row.reason()).contains("未声明许可证");
    assertThat(row.reason()).contains("不猜许可证");
  }

  @Test
  void 精确命中拒绝_理由里带命中规则与义务() {
    EvaluationRow row =
        LicensePolicyService.evaluateOne(
            asset("a", "1.0.0", "AGPL-3.0-only"),
            "AGPL-3.0-only",
            policies(policy("AGPL-3.0-only", LicenseAction.DENY, "网络服务即触发开源义务")));

    assertThat(row.action()).isEqualTo(LicenseAction.DENY);
    assertThat(row.matchedRule()).isEqualTo("AGPL-3.0-only");
    assertThat(row.obligation()).isEqualTo("网络服务即触发开源义务");
    assertThat(row.reason()).contains("命中规则 AGPL-3.0-only");
  }

  @Test
  void 废弃简写归一_让配置的GPL规则真正生效() {
    // 真实 SBOM 里写的是 GPL-3.0（SPDX 已废弃），策略里配的是 GPL-3.0-only
    EvaluationRow row =
        LicensePolicyService.evaluateOne(
            asset("a", "1.0.0", "GPL-3.0"),
            "GPL-3.0",
            policies(policy("GPL-3.0-only", LicenseAction.REVIEW, "强 copyleft")));

    assertThat(row.action()).isEqualTo(LicenseAction.REVIEW);
    assertThat(row.matchedRule()).contains("GPL-3.0-only").contains("归一化");
  }

  @Test
  void 无匹配且无兜底_判为需审查且不假装有规则() {
    EvaluationRow row =
        LicensePolicyService.evaluateOne(
            asset("a", "1.0.0", "Zlib"), "Zlib", policies(policy("MIT", LicenseAction.ALLOW, null)));

    assertThat(row.action()).isEqualTo(LicenseAction.REVIEW);
    assertThat(row.matchedRule()).isEmpty();
    assertThat(row.reason()).contains("无匹配规则");
  }

  @Test
  void 双许可OR_按较宽松的一项放行并把口径写进理由() {
    Map<String, PolicyRow> table =
        policies(
            policy("MIT", LicenseAction.ALLOW, "保留许可证文本"),
            policy("GPL-3.0-only", LicenseAction.REVIEW, "强 copyleft"));

    EvaluationRow row =
        LicensePolicyService.evaluateOne(asset("a", "1.0.0", "MIT OR GPL-3.0-only"), "MIT OR GPL-3.0-only", table);

    assertThat(row.action()).isEqualTo(LicenseAction.ALLOW);
    assertThat(row.matchedRule()).isEqualTo("MIT");
    assertThat(row.reason()).contains("OR");
  }

  @Test
  void 表达式无法解析_判为需审查且给出原因() {
    EvaluationRow row =
        LicensePolicyService.evaluateOne(
            asset("a", "1.0.0", "(MIT OR"), "(MIT OR", policies(policy("MIT", LicenseAction.ALLOW, null)));

    assertThat(row.action()).isEqualTo(LicenseAction.REVIEW);
    assertThat(row.matchedRule()).isEmpty();
    assertThat(row.reason()).contains("无法可靠解析");
    assertThat(row.reason()).contains("括号");
  }

  @Test
  void 策略ID大小写不同也能命中() {
    EvaluationRow row =
        LicensePolicyService.evaluateOne(
            asset("a", "1.0.0", "MIT"), "MIT", policies(policy("mit", LicenseAction.ALLOW, null)));

    assertThat(row.action()).isEqualTo(LicenseAction.ALLOW);
  }

  @Test
  void match_无任何规则时返回需审查而不是放行() {
    LicensePolicyService.Match match = LicensePolicyService.match("MIT", Map.of());

    assertThat(match.action()).isEqualTo(LicenseAction.REVIEW);
    assertThat(match.matchedRule()).isEmpty();
  }

  @Test
  void 提示_未配置策略时明确说明这不是通过() {
    String notice = LicensePolicyService.buildNotice(List.of(), null, 0);

    assertThat(notice).contains("尚未配置任何许可证策略");
    assertThat(notice).contains("这不是通过");
  }

  @Test
  void 提示_未声明许可证数量与缺少DENY规则都要说出来() {
    String notice =
        LicensePolicyService.buildNotice(
            List.of(policy("MIT", LicenseAction.ALLOW, null)),
            policy("MIT", LicenseAction.ALLOW, null),
            3);

    assertThat(notice).contains("3 个组件未声明许可证");
    assertThat(notice).contains("没有任何 DENY 规则");
  }

  @Test
  void 提示_未配置兜底规则时说明未命中会落到需审查() {
    String notice =
        LicensePolicyService.buildNotice(
            List.of(policy("MIT", LicenseAction.ALLOW, null)), null, 0);

    assertThat(notice).contains("未配置兜底规则");
    assertThat(notice).contains("需审查");
  }
}
