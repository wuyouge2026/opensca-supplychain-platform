package com.opensca.api.license;

import java.util.Locale;

/**
 * 许可证策略动作（策略即代码的三档判定）。
 *
 * <p>严重度顺序固定为 {@code ALLOW < REVIEW < DENY}：多许可证表达式的合并、以及"哪条规则生效"
 * 都依赖这个全序，散落成 if/else 迟早出现两处判断不一致。
 *
 * <p>为什么默认档是 {@link #REVIEW} 而不是 ALLOW：没有命中任何规则、或组件未声明许可证时，
 * 正确的结论是"需要人看"，不是"没问题"。默认放行等于静默豁免。
 */
public enum LicenseAction {
  ALLOW,
  REVIEW,
  DENY;

  /** 解析动作字符串（大小写不敏感）；非法值返回 {@code null}，由调用方给出可读错误。 */
  public static LicenseAction parse(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    try {
      return valueOf(raw.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  /** 是否不低于另一动作的严重度。 */
  public boolean isAtLeast(LicenseAction other) {
    return severity() >= other.severity();
  }

  /** 取更严重的那个（用于 AND：组合里最严的一项决定结论）。 */
  public static LicenseAction mostSevere(LicenseAction a, LicenseAction b) {
    return a.isAtLeast(b) ? a : b;
  }

  /** 取更宽松的那个（用于 OR：双许可可以选择较宽松的一项）。 */
  public static LicenseAction leastSevere(LicenseAction a, LicenseAction b) {
    return a.isAtLeast(b) ? b : a;
  }

  private int severity() {
    return switch (this) {
      case ALLOW -> 0;
      case REVIEW -> 1;
      case DENY -> 2;
    };
  }
}
