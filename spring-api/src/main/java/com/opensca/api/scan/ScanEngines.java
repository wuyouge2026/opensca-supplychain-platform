package com.opensca.api.scan;

import java.util.ArrayList;
import java.util.List;

/**
 * 扫描引擎可勾选（per-engine selection）的单一事实源（2026-12-14）。
 *
 * <p>背景：扫描引擎阶段此前只看「环境是否具备」（例如有没有 trivy 二进制），没有
 * 「用户这次要不要跑」这一维。请求新增可选的 {@code enabled_engines} 后，合法值、
 * 校验与错误文案必须只有一份定义——Controller、Service 各写一遍必然会改一处漏一处。
 *
 * <p>契约（与 scanner 侧 {@code core/engine_selection.py} 保持同一份名单）：
 *
 * <ul>
 *   <li><b>缺省 / null</b>：全部引擎按现有逻辑跑，零行为变化（向后兼容所有老调用方）
 *   <li><b>空列表</b>：{@link IllegalArgumentException} → 400（"一个引擎都不跑"不是有效扫描）
 *   <li><b>未知引擎名</b>：{@link IllegalArgumentException} → 400 并列出合法值
 * </ul>
 *
 * <p>{@code guarddog} 虽在 scanner 的 {@code supported_engines} 里声明，但没有对应的
 * Stage，因此<b>不在</b>可选名单：给它加勾选只会做出一个"勾了也不跑"的假开关。
 */
public final class ScanEngines {

  /** 有独立 Stage、可被勾选的引擎（顺序即界面展示顺序）。 */
  public static final List<String> ALL =
      List.of(
          "trivy",
          "semgrep",
          "depreach",
          "osvscanner",
          "dast",
          "provenance",
          "code_clone",
          "zizmor");

  private ScanEngines() {}

  /**
   * 校验并规范化引擎勾选。
   *
   * <p>兼容两种入参形态：重复参数（{@code enabledEngines=trivy&enabledEngines=semgrep}）
   * 已被 Spring 绑定成多元素列表；单值里带逗号（{@code enabledEngines=trivy,semgrep}）
   * 在这里再拆一次，JSON 调用方直接传 {@code "trivy,semgrep"} 也能用。去空白、去空串、
   * 按出现顺序去重。
   *
   * @param raw 请求里的原始引擎列表；{@code null} 表示未传（= 全部引擎）
   * @return 规范化后的不可变列表；{@code raw} 为 {@code null} 时返回 {@code null}
   *     （绝不能替换成"全量列表"：调用方靠 null 判断"未指定"以保持零行为变化）
   * @throws IllegalArgumentException 空列表或含未知引擎名；消息直接给调用方看
   */
  public static List<String> normalize(List<String> raw) {
    if (raw == null) {
      return null;
    }
    List<String> names = new ArrayList<>();
    for (String value : raw) {
      if (value == null) {
        continue;
      }
      for (String part : value.split(",")) {
        String name = part.trim();
        if (!name.isEmpty() && !names.contains(name)) {
          names.add(name);
        }
      }
    }
    if (names.isEmpty()) {
      throw new IllegalArgumentException(
          "enabledEngines 不能为空：一次扫描至少要选一个引擎；可选值：" + String.join(", ", ALL));
    }
    List<String> unknown = new ArrayList<>();
    for (String name : names) {
      if (!ALL.contains(name)) {
        unknown.add(name);
      }
    }
    if (!unknown.isEmpty()) {
      throw new IllegalArgumentException(
          "未知的扫描引擎：" + String.join(", ", unknown) + "；可选值：" + String.join(", ", ALL));
    }
    return List.copyOf(names);
  }
}
