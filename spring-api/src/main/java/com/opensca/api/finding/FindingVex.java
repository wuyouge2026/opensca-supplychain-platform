package com.opensca.api.finding;

import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * VEX（漏洞可利用性交换）声明的词表与校验。
 *
 * <p>为什么把词表与校验集中在一处：VEX 等于给运维一条「声明该漏洞在本产品中不可利用」的
 * <b>合法豁免通道</b>。一旦允许自由文本或放宽取值，它就从"技术判定"退化成"合法地藏风险"。
 * 因此这里定三条硬规则，并作为唯一入口（Service 与 Controller 共用）：
 *
 * <ol>
 *   <li>状态与理由都只接受标准词表（对齐 OpenVEX 的 status / justification）；
 *   <li>只有 {@code NOT_AFFECTED} 允许、且必须给出理由；
 *   <li>其余状态不得携带理由，避免出现自相矛盾的声明。
 * </ol>
 *
 * <p>本类只做"取值合法性"判断，不做"该不该豁免"的业务判断。
 */
public final class FindingVex {

  private FindingVex() {}

  /** VEX 状态（对齐 OpenVEX status 词表）。 */
  public enum Status {
    /** 未做判定（默认值，存量数据一律如此） */
    NOT_STARTED,
    /** 已判定：本产品不受该漏洞影响（必须带理由） */
    NOT_AFFECTED,
    /** 已判定：受影响，待修复 */
    AFFECTED,
    /** 已修复 */
    FIXED,
    /** 调查中 */
    UNDER_INVESTIGATION
  }

  /** {@code NOT_AFFECTED} 的理由（对齐 OpenVEX justification 词表）。 */
  public enum Justification {
    COMPONENT_NOT_PRESENT,
    VULNERABLE_CODE_NOT_PRESENT,
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH,
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY,
    INLINE_MITIGATIONS_ALREADY_EXIST
  }

  /**
   * 解析 VEX 状态。
   *
   * @param raw 前端/导入文档传来的状态字符串（大小写不敏感）
   * @return 状态枚举
   * @throws IllegalArgumentException 取值不在词表内（由 ApiExceptionHandler 转 400）
   */
  public static Status parseStatus(String raw) {
    String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
    try {
      return Status.valueOf(value);
    } catch (IllegalArgumentException ex) {
      throw new IllegalArgumentException("VEX 状态不合法：" + raw + "（可选：" + statuses() + "）");
    }
  }

  /**
   * 解析判定理由。
   *
   * @param raw 理由字符串；空值表示未给理由
   * @return 理由枚举或 {@code null}
   * @throws IllegalArgumentException 取值不在词表内（400）
   */
  public static Justification parseJustification(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    String value = raw.trim().toUpperCase(Locale.ROOT);
    try {
      return Justification.valueOf(value);
    } catch (IllegalArgumentException ex) {
      throw new IllegalArgumentException(
          "VEX 理由不合法：" + raw + "（可选：" + justifications() + "）");
    }
  }

  /**
   * 校验状态与理由的组合是否自洽。
   *
   * @param status 状态
   * @param justification 理由（可为 null）
   * @throws IllegalArgumentException 组合不合法（400）
   */
  public static void validate(Status status, Justification justification) {
    if (status == Status.NOT_AFFECTED && justification == null) {
      throw new IllegalArgumentException(
          "判定为 NOT_AFFECTED 必须给出理由（justification）——无理由的豁免等同于藏风险");
    }
    if (status != Status.NOT_AFFECTED && justification != null) {
      throw new IllegalArgumentException("仅 NOT_AFFECTED 可携带理由；当前状态为 " + status.name());
    }
  }

  /** 状态词表（用于错误提示，避免调用方去翻代码）。 */
  public static String statuses() {
    return Arrays.stream(Status.values()).map(Enum::name).collect(Collectors.joining("/"));
  }

  /** 理由词表（用于错误提示）。 */
  public static String justifications() {
    return Arrays.stream(Justification.values()).map(Enum::name).collect(Collectors.joining("/"));
  }

  // ── OpenVEX 互操作（导入/导出用）────────────────────────────
  // 为什么单独放这几个方法：OpenVEX 的取值是小写 snake_case（not_affected /
  // vulnerable_code_not_in_execute_path），平台内部用大写枚举名；两边互转必须集中
  // 在一处，否则导入/导出各写一遍就会出现"导入能读、导出读不回"的不对称。

  /** 平台枚举名 → OpenVEX 状态值（小写）。 */
  public static String toOpenVexStatus(Status status) {
    return status.name().toLowerCase(Locale.ROOT);
  }

  /** 平台枚举名 → OpenVEX 理由值（小写）；无理由返回空串。 */
  public static String toOpenVexJustification(Justification justification) {
    return justification == null ? "" : justification.name().toLowerCase(Locale.ROOT);
  }

  /**
   * 从 finding 标题里抽取漏洞编号（CVE-YYYY-NNNN 形式）。
   *
   * <p>为什么从标题取：平台里 trivy/osv 的漏洞发现标题本身就带编号
   * （如"CVE-2021-44228 ..."），而 raw_json.rule_id 要逐行解析 JSON 才能取（见 FindingService 注释）。
   * 取不到时返回空串，调用方应回退到标题全文作为标识，不要编造编号。
   */
  public static String vulnerabilityIdFromTitle(String title) {
    if (title == null || title.isBlank()) {
      return "";
    }
    java.util.regex.Matcher matcher =
        java.util.regex.Pattern.compile("(?i)(CVE-[0-9]{4}-[0-9]{4,})").matcher(title);
    return matcher.find() ? matcher.group(1).toUpperCase(Locale.ROOT) : "";
  }

  /**
   * 从 purl 取组件名：{@code pkg:npm/lodash@4.17.21} → {@code lodash}。
   *
   * <p>取不到（空串、非法）返回空串，调用方回退到"不按组件过滤"。
   */
  public static String componentNameFromPurl(String purl) {
    if (purl == null || purl.isBlank()) {
      return "";
    }
    String body = purl.trim();
    int at = body.indexOf('@');
    if (at > 0) {
      body = body.substring(0, at);
    }
    int slash = body.lastIndexOf('/');
    String name = slash >= 0 ? body.substring(slash + 1) : body;
    // 去掉 purl 类型前缀（pkg:npm）里剩下的冒号
    int colon = name.indexOf(':');
    return colon >= 0 ? name.substring(colon + 1) : name;
  }
}