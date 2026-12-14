package com.opensca.api.ai;

import java.util.regex.Pattern;

/**
 * 工具名 / 动作 id 的「线上名」映射（点号 ↔ 下划线）。
 *
 * <p><b>为什么需要这一层：</b>OpenAI 的 function name 规范是 {@code [a-zA-Z0-9_-]{1,64}}，
 * 点号不在字符集里；而本平台的工具名与动作 id 都是 {@code findings.stats} /
 * {@code finding.review} 这种点号形式——提示词、只读白名单（{@link CopilotTools}）与动作注册表
 * （{@code CopilotActionRegistry}）全都用它。于是发给模型前把点换成下划线，收回
 * {@code toolCalls[].name} 时再换回点号。
 *
 * <p><b>为什么必须是两端唯一实现：</b>scanner 原样返回网关给的名字（线上名），Spring 侧若拿它
 * 直接查白名单/动作注册表，会「工具有定义却永远匹配不上」。映射写两份迟早会分叉，所以只有这里
 * 一处 {@link #toWire} / {@link #fromWire}。
 *
 * <p><b>不变式：</b>内部名里不得出现下划线。否则 {@code a_b.c} 与 {@code a.b_c} 会映射到同一个
 * 线上名，{@link #fromWire} 无法还原原意。{@code CopilotToolNamesTest} 会遍历全部工具名与动作 id
 * 把这条不变式钉住；将来新增工具时若名字带下划线，那条测试会直接失败。
 */
public final class CopilotToolNames {

  /** 与 scanner 的 {@code _TOOL_NAME_PATTERN} 完全一致的线上名规范。 */
  public static final Pattern WIRE_NAME = Pattern.compile("[a-zA-Z0-9_-]{1,64}");

  /**
   * 可解析的名字：线上名再宽容一个点号。
   *
   * <p>少数网关会把点号名原样回传；这种名字仍能靠 {@link #fromWire} 对点号幂等而正确解析，
   * 不该当作垃圾丢掉。
   */
  public static final Pattern RESOLVABLE_NAME = Pattern.compile("[a-zA-Z0-9_.-]{1,64}");

  private CopilotToolNames() {}

  /**
   * 内部名 → 线上名（点号换成下划线）。
   *
   * @param name 内部名（如 {@code findings.stats}）；可为 null
   * @return 线上名（如 {@code findings_stats}）；null 返回空串
   */
  public static String toWire(String name) {
    return name == null ? "" : name.trim().replace('.', '_');
  }

  /**
   * 线上名 → 内部名（下划线换回点号）。
   *
   * <p>{@code toolCalls[].name} 与回灌给模型的 {@code function.name} 都用它还原/校正。
   *
   * @param name 线上名（如 {@code findings_stats}）；点号名会原样返回（幂等）；可为 null
   * @return 内部名（如 {@code findings.stats}）；null 返回空串
   */
  public static String fromWire(String name) {
    return name == null ? "" : name.trim().replace('_', '.');
  }

  /**
   * 是否是合规的线上名（可直接放进 {@code tools[].function.name}）。
   *
   * @param name 待校验名字
   * @return 合规为 true；null / 空白 / 含点号或空格 / 超过 64 字符均为 false
   */
  public static boolean isWireName(String name) {
    return name != null && WIRE_NAME.matcher(name.trim()).matches();
  }

  /**
   * 名字是否可能对应某个工具或动作（线上名或点号名都算）。
   *
   * <p>用途是区分「不认识的名字」与「根本不是名字的垃圾」：前者交给白名单拒绝，
   * 后者在错误里明确说「不合法」，模型才知道要改格式而不是改工具。
   *
   * @param name 待校验名字
   * @return 可能可解析为 true；null / 含空格等非法字符 / 超过 64 字符为 false
   */
  public static boolean isResolvable(String name) {
    return name != null && RESOLVABLE_NAME.matcher(name.trim()).matches();
  }
}
