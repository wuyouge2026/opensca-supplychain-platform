package com.opensca.api.license;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;

/**
 * SPDX 许可证表达式解析与保守求值。
 *
 * <p>为什么必须解析表达式而不是把整串当 ID 查表：真实 SBOM 里大量是
 * {@code MIT OR Apache-2.0}、{@code GPL-2.0-only AND MIT} 这类表达式。按整串查表必然查不到，
 * 于是全都落到"未命中"档 —— 结果看起来是"谨慎"，实际是把双许可项目一律标成需审查，
 * 报告就失去区分度（用户会开始无视它）。
 *
 * <p>求值口径（两个方向都偏保守，宁可 REVIEW 也不放行）：
 * <ul>
 *   <li>{@code OR}（双许可，被许可方有选择权）→ 取**较宽松**的一项：{@code MIT OR GPL-3.0} 可以只按 MIT 用；
 *   <li>{@code AND}（必须同时满足）→ 取**较严格**的一项；
 *   <li>{@code WITH}（例外条款，如 {@code GPL-2.0-only WITH Classpath-exception-2.0}）→ 按主许可证判定，
 *       例外只写进理由，不改变动作（例外的作用是放宽，我们没有足够信息判断放宽到什么程度）；
 *   <li>解析不出来（括号不配对、出现未知操作符等）→ **无效**，由调用方判为 REVIEW，绝不当作单许可证放行。
 * </ul>
 *
 * <p>纯函数、无外部依赖，便于单测锁死口径。
 */
public final class LicenseExpression {

  /** 兜底规则用的伪许可证 ID。 */
  public static final String FALLBACK_LICENSE_ID = "*";

  private final String raw;
  private final Node root;
  private final String invalidReason;

  private LicenseExpression(String raw, Node root, String invalidReason) {
    this.raw = raw;
    this.root = root;
    this.invalidReason = invalidReason;
  }

  /** 解析表达式；失败不抛异常（许可证串来自扫描产物，属不可信输入）。 */
  public static LicenseExpression parse(String raw) {
    String trimmed = raw == null ? "" : raw.trim();
    if (trimmed.isEmpty()) {
      return new LicenseExpression(trimmed, null, "未声明许可证");
    }
    try {
      List<String> tokens = tokenize(trimmed);
      if (tokens.isEmpty()) {
        return new LicenseExpression(trimmed, null, "未声明许可证");
      }
      Parser parser = new Parser(tokens);
      Node node = parser.parseExpression();
      if (parser.hasMore()) {
        return new LicenseExpression(trimmed, null, "表达式含无法识别的片段: " + parser.peek());
      }
      return new LicenseExpression(trimmed, node, null);
    } catch (IllegalArgumentException ex) {
      return new LicenseExpression(trimmed, null, ex.getMessage());
    }
  }

  public boolean isValid() {
    return root != null;
  }

  /** 无效时的可读原因（用于判定理由，不用于日志）。 */
  public String invalidReason() {
    return invalidReason == null ? "" : invalidReason;
  }

  /** 原始表达式。 */
  public String raw() {
    return raw;
  }

  /** 表达式中出现的许可证 ID（去重、按出现顺序）。 */
  public List<String> licenseIds() {
    LinkedHashSet<String> ids = new LinkedHashSet<>();
    collect(root, ids);
    return new ArrayList<>(ids);
  }

  /**
   * 求值。
   *
   * @param actionOf 单个许可证 ID 的动作查询函数；**必须永不返回 {@code null}**
   *                 （未命中策略时由调用方返回 REVIEW）
   */
  public Decision decide(Function<String, LicenseAction> actionOf) {
    if (!isValid()) {
      return new Decision(LicenseAction.REVIEW, "", invalidReason());
    }
    return root.decide(actionOf);
  }

  /** 判定结果：动作 + 决定性许可证 + 可读理由（报告与页面都要展示理由，不能只给结论）。 */
  public record Decision(LicenseAction action, String decidingLicenseId, String note) {}

  // ── 内部实现 ──────────────────────────────────────────────

  private sealed interface Node permits Leaf, Or, And {
    Decision decide(Function<String, LicenseAction> actionOf);

    void collect(LinkedHashSet<String> ids);
  }

  private record Leaf(String licenseId, String exceptionId) implements Node {
    @Override
    public Decision decide(Function<String, LicenseAction> actionOf) {
      LicenseAction action = actionOf.apply(licenseId);
      if (action == null) {
        action = LicenseAction.REVIEW;
      }
      String note =
          exceptionId == null
              ? "按许可证 " + licenseId + " 判定"
              : "按许可证 " + licenseId + " 判定（例外条款 " + exceptionId + " 未改变动作）";
      return new Decision(action, licenseId, note);
    }

    @Override
    public void collect(LinkedHashSet<String> ids) {
      ids.add(licenseId);
    }
  }

  private record Or(List<Node> children) implements Node {
    @Override
    public Decision decide(Function<String, LicenseAction> actionOf) {
      Decision best = null;
      for (Node child : children) {
        Decision decision = child.decide(actionOf);
        // 取"最宽松"的那一项：双许可意味着被许可方可以只选择其中一项（同分保留先出现者）
        if (best == null || !decision.action().isAtLeast(best.action())) {
          best = decision;
        }
      }
      // 双许可：被许可方可以只选择其中一项，因此取较宽松的一项（这也是"允许选择"的本意）
      return new Decision(
          best.action(), best.decidingLicenseId(), "双许可/多许可（OR）：按较宽松的 " + best.note());
    }

    @Override
    public void collect(LinkedHashSet<String> ids) {
      children.forEach(child -> child.collect(ids));
    }
  }

  private record And(List<Node> children) implements Node {
    @Override
    public Decision decide(Function<String, LicenseAction> actionOf) {
      Decision worst = null;
      for (Node child : children) {
        Decision decision = child.decide(actionOf);
        if (worst == null || decision.action().isAtLeast(worst.action())) {
          worst = decision;
        }
      }
      return new Decision(
          worst.action(), worst.decidingLicenseId(), "组合许可证（AND）：按较严格的 " + worst.note());
    }

    @Override
    public void collect(LinkedHashSet<String> ids) {
      children.forEach(child -> child.collect(ids));
    }
  }

  private static void collect(Node node, LinkedHashSet<String> ids) {
    if (node != null) {
      node.collect(ids);
    }
  }

  private static List<String> tokenize(String raw) {
    // 括号可能与相邻 ID 无空格相连，先规范化成独立 token
    String normalized = raw.replace("(", " ( ").replace(")", " ) ").replaceAll("\\s+", " ").trim();
    List<String> tokens = new ArrayList<>();
    for (String token : normalized.split(" ")) {
      if (!token.isEmpty()) {
        tokens.add(token);
      }
    }
    return tokens;
  }

  /** 递归下降：expr := and ( OR and )* ; and := factor ( AND factor )* ; factor := '(' expr ')' | ID [ WITH ID ] */
  private static final class Parser {
    private final List<String> tokens;
    private int index;

    Parser(List<String> tokens) {
      this.tokens = tokens;
    }

    boolean hasMore() {
      return index < tokens.size();
    }

    String peek() {
      return hasMore() ? tokens.get(index) : "";
    }

    Node parseExpression() {
      List<Node> children = new ArrayList<>();
      children.add(parseAnd());
      while (isCurrent("OR")) {
        index++;
        children.add(parseAnd());
      }
      return children.size() == 1 ? children.get(0) : new Or(children);
    }

    private Node parseAnd() {
      List<Node> children = new ArrayList<>();
      children.add(parseFactor());
      while (isCurrent("AND")) {
        index++;
        children.add(parseFactor());
      }
      return children.size() == 1 ? children.get(0) : new And(children);
    }

    private Node parseFactor() {
      if (!hasMore()) {
        throw new IllegalArgumentException("括号不配对或表达式不完整：缺少许可证 ID");
      }
      String token = tokens.get(index);
      if ("(".equals(token)) {
        index++;
        Node inner = parseExpression();
        if (!hasMore() || !")".equals(tokens.get(index))) {
          throw new IllegalArgumentException("括号不配对：表达式无法确定优先级");
        }
        index++;
        return inner;
      }
      if (")".equals(token)) {
        throw new IllegalArgumentException("括号不配对：出现多余的 ')'");
      }
      if (isOperatorKeyword(token)) {
        throw new IllegalArgumentException("表达式不合法：操作符 " + token + " 位置错误");
      }
      index++;
      String licenseId = token;
      String exceptionId = null;
      if (isCurrent("WITH")) {
        index++;
        if (!hasMore() || ")".equals(tokens.get(index)) || isOperatorKeyword(tokens.get(index))) {
          throw new IllegalArgumentException("WITH 后缺少例外条款 ID");
        }
        exceptionId = tokens.get(index);
        index++;
      }
      return new Leaf(licenseId, exceptionId);
    }

    /** 当前 token 是否就是指定关键字（大小写不敏感，如 AND/OR/WITH）。 */
    private boolean isCurrent(String keyword) {
      return hasMore() && keyword.equalsIgnoreCase(tokens.get(index));
    }

    /** token 是否是操作符关键字（用于识别"操作符位置错误"）。 */
    private static boolean isOperatorKeyword(String token) {
      return "AND".equalsIgnoreCase(token)
          || "OR".equalsIgnoreCase(token)
          || "WITH".equalsIgnoreCase(token);
    }
  }
}