package com.opensca.api.license;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * SPDX 表达式求值口径。
 *
 * <p>锁住的是"保守方向不能反"：解析不出来必须 REVIEW（不能当单许可证放行），
 * OR 取宽松（双许可确实有选择权）、AND 取严格。
 */
class LicenseExpressionTest {

  @Test
  void 单许可证_直接取其动作() {
    LicenseExpression expression = LicenseExpression.parse("MIT");

    assertThat(expression.isValid()).isTrue();
    assertThat(expression.decide(id -> LicenseAction.ALLOW).action()).isEqualTo(LicenseAction.ALLOW);
    assertThat(expression.decide(id -> LicenseAction.DENY).action()).isEqualTo(LicenseAction.DENY);
  }

  @Test
  void 双许可OR_取较宽松的一项() {
    LicenseExpression expression = LicenseExpression.parse("MIT OR GPL-3.0-only");

    Map<String, LicenseAction> actions =
        Map.of("MIT", LicenseAction.ALLOW, "GPL-3.0-only", LicenseAction.REVIEW);
    LicenseExpression.Decision decision = expression.decide(actions::get);

    // 被许可方可以只选择 MIT 使用 → 结论 ALLOW，且理由写清是 OR 的宽松口径
    assertThat(decision.action()).isEqualTo(LicenseAction.ALLOW);
    assertThat(decision.decidingLicenseId()).isEqualTo("MIT");
    assertThat(decision.note()).contains("OR");
  }

  @Test
  void 双许可OR_两项都被拒时仍然是拒绝() {
    LicenseExpression expression = LicenseExpression.parse("GPL-3.0-only OR AGPL-3.0-only");

    LicenseExpression.Decision decision =
        expression.decide(id -> LicenseAction.DENY);

    assertThat(decision.action()).isEqualTo(LicenseAction.DENY);
  }

  @Test
  void 组合AND_取较严格的一项() {
    LicenseExpression expression = LicenseExpression.parse("MIT AND GPL-3.0-only");

    Map<String, LicenseAction> actions =
        Map.of("MIT", LicenseAction.ALLOW, "GPL-3.0-only", LicenseAction.DENY);
    LicenseExpression.Decision decision = expression.decide(actions::get);

    assertThat(decision.action()).isEqualTo(LicenseAction.DENY);
    assertThat(decision.decidingLicenseId()).isEqualTo("GPL-3.0-only");
    assertThat(decision.note()).contains("AND");
  }

  @Test
  void 带括号_按括号分组() {
    LicenseExpression expression = LicenseExpression.parse("(MIT OR Apache-2.0) AND GPL-3.0-only");

    Map<String, LicenseAction> actions =
        Map.of(
            "MIT", LicenseAction.ALLOW,
            "Apache-2.0", LicenseAction.ALLOW,
            "GPL-3.0-only", LicenseAction.REVIEW);
    LicenseExpression.Decision decision = expression.decide(actions::get);

    assertThat(expression.isValid()).isTrue();
    assertThat(decision.action()).isEqualTo(LicenseAction.REVIEW);
    assertThat(decision.decidingLicenseId()).isEqualTo("GPL-3.0-only");
  }

  @Test
  void WITH例外_按主许可证判定并把例外写进理由() {
    LicenseExpression expression =
        LicenseExpression.parse("GPL-2.0-only WITH Classpath-exception-2.0");

    LicenseExpression.Decision decision = expression.decide(id -> LicenseAction.REVIEW);

    assertThat(expression.isValid()).isTrue();
    assertThat(expression.licenseIds()).containsExactly("GPL-2.0-only");
    assertThat(decision.action()).isEqualTo(LicenseAction.REVIEW);
    assertThat(decision.note()).contains("Classpath-exception-2.0");
    // 例外是"放宽"，但我们没有足够信息判断放宽程度 → 不改变动作
    assertThat(decision.note()).contains("未改变动作");
  }

  @Test
  void 大小写不敏感的操作符() {
    LicenseExpression expression = LicenseExpression.parse("MIT or Apache-2.0");

    assertThat(expression.isValid()).isTrue();
    assertThat(expression.licenseIds()).containsExactly("MIT", "Apache-2.0");
  }

  @Test
  void 括号不配对_判为无效而不是当单许可证放行() {
    LicenseExpression expression = LicenseExpression.parse("(MIT OR Apache-2.0");

    assertThat(expression.isValid()).isFalse();
    assertThat(expression.invalidReason()).contains("括号");
    // 无效表达式一律 REVIEW：这是红线，宁可多审查也不放行
    assertThat(expression.decide(id -> LicenseAction.ALLOW).action())
        .isEqualTo(LicenseAction.REVIEW);
  }

  @Test
  void 空表达式_判为无效且理由是可读中文() {
    LicenseExpression expression = LicenseExpression.parse("   ");

    assertThat(expression.isValid()).isFalse();
    assertThat(expression.invalidReason()).contains("未声明许可证");
  }

  @Test
  void 尾部多余片段_判为无效() {
    assertThat(LicenseExpression.parse("MIT GPL-3.0-only").isValid()).isFalse();
  }

  @Test
  void 操作符位置错误_判为无效() {
    assertThat(LicenseExpression.parse("OR MIT").isValid()).isFalse();
    assertThat(LicenseExpression.parse("MIT AND").isValid()).isFalse();
    assertThat(LicenseExpression.parse("MIT WITH").isValid()).isFalse();
  }

  @Test
  void 重复许可证_去重且保留出现顺序() {
    LicenseExpression expression = LicenseExpression.parse("MIT AND MIT AND Apache-2.0");

    assertThat(expression.licenseIds()).containsExactly("MIT", "Apache-2.0");
  }

  @Test
  void 查询函数返回null_按需审查兜底而不是放行() {
    LicenseExpression expression = LicenseExpression.parse("MIT");

    assertThat(expression.decide(id -> null).action()).isEqualTo(LicenseAction.REVIEW);
  }

  @Test
  void 动作严重度全序() {
    assertThat(LicenseAction.mostSevere(LicenseAction.ALLOW, LicenseAction.DENY))
        .isEqualTo(LicenseAction.DENY);
    assertThat(LicenseAction.leastSevere(LicenseAction.DENY, LicenseAction.REVIEW))
        .isEqualTo(LicenseAction.REVIEW);
    assertThat(LicenseAction.parse("deny")).isEqualTo(LicenseAction.DENY);
    assertThat(LicenseAction.parse("放行")).isNull();
  }
}
