package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.opensca.api.finding.FindingDto;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * 修复建议负载里「平台口径」上下文的组装测试。
 *
 * <p>为什么单独测这块：它是喂给大模型的上下文，而模型看不到平台语义时会把
 * "漏洞函数未被任何代码调用"误读成"不用修"。这里锁住三件事：
 * <ul>
 *   <li>引擎来源按 {@code +} 拆分、多引擎命中可判定；</li>
 *   <li>可达性归一为 REACHABLE / UNREACHABLE / UNKNOWN（三条来源：depreach 的
 *       {@code reachability.{url}.is_reachable}、osv 的 {@code is_called}、都没有则 UNKNOWN）；</li>
 *   <li>**确实缺失**的字段要进 {@code missing_fields} —— 让模型不必分辨"没有"与"没给它"。</li>
 * </ul>
 *
 * <p>字段名是提示词契约的一部分（提示词按名引用），改名必须同步改提示词并递增版本。
 */
class AiServiceTest {

  /** 构造最小可用的发现；只关心 rawJson 与 VEX，其余字段给占位值。 */
  private static FindingDto finding(
      Map<String, Object> rawJson, String severity, String vexStatus, String vexJustification) {
    return new FindingDto(
        1L, 10L, 20L, "标题", severity, "lodash", "4.17.20", "CONFIRMED",
        vexStatus, vexJustification, null, null, null,
        rawJson, List.of(), List.of(), null, null);
  }

  private static Map<String, Object> contextOf(Map<String, Object> extra) {
    Map<String, Object> raw = Map.of("extra_data", extra);
    return AiService.buildPlatformContext(
        finding(raw, "HIGH", null, null), raw);
  }

  // ── fixed_version 缺失时的“文本推导候选”（用户真实碰到的场景） ─────────────────

  /** 引擎常不把修复版本落进 fixed_version，但“before X”就写在标题/描述里。 */
  // ── 上游引用链接里的修复版本（真实现场：#537） ──────────────────────────────

  /**
   * release tag 是可解析的修复版本来源。
   *
   * <p>实测 finding 537：extra_data.fixed_version 是空串，标题只写
   * “the fix there was in - react-router@6.30.4”（那是**当前已安装版本**，当升级目标等于让用户
   * 原地不动），而 references 里的 releases/tag/react-router@7.18.0 才指向真正的修复版本。
   */
  @Test
  void derivesFixedVersionFromReleaseTag() {
    List<String> refs = List.of(
        "https://github.com/remix-run/react-router/security/advisories/GHSA-wrjc-x8rr-h8h6",
        "https://github.com/remix-run/react-router/releases/tag/react-router@7.18.0");
    assertEquals("7.18.0", AiService.deriveFixedVersionFromReferences(refs));
    // 不带包名的 tag 也认（常见形式）
    assertEquals("1.2.3", AiService.deriveFixedVersionFromReferences(List.of("x/releases/tag/v1.2.3")));
    // 没有 release tag 就不能凭 CHANGELOG 锚点猜：v7180 到底是 7.18.0 还是 7.1.80 无法判定
    assertEquals("", AiService.deriveFixedVersionFromReferences(
        List.of("https://github.com/remix-run/react-router/blob/main/CHANGELOG.md#v7180")));
    assertEquals("", AiService.deriveFixedVersionFromReferences(null));
    assertEquals("", AiService.deriveFixedVersionFromReferences("not-a-list"));
  }

  /** 有 release tag 时，上下文给出带来源标注的候选值，并且照旧把 fixed_version 列进缺失。 */
  @Test
  void hintsFixedVersionFromReferencesWhenTextHasNoBoundary() {
    Map<String, Object> extra = Map.of(
        "source", "osv-scanner+trivy",
        "fixed_version", "",
        "references", List.of("https://github.com/remix-run/react-router/releases/tag/react-router@7.18.0"));
    Map<String, Object> context = contextOf(extra);

    assertEquals("7.18.0", context.get("fixed_version_hint"));
    assertTrue(String.valueOf(context.get("fixed_version_hint_source")).contains("release tag"));
    assertTrue(((List<?>) context.get("missing_fields")).contains("fixed_version"));
    assertFalse(context.containsKey("fixed_version_gap"), "有候选值就不再说“给不出来”");
  }

  /**
   * 确实给不出修复版本时，必须说清缺口在哪 + 下一步去哪找，而不是留一句“无法确定”。
   */
  @Test
  void explainsFixedVersionGapInsteadOfDeadEnd() {
    Map<String, Object> raw = new java.util.HashMap<>();
    raw.put("extra_data", Map.of("source", "osv-scanner", "fixed_version", ""));
    raw.put("recommendation", "升级 react-router 6.30.4 至 ");

    Map<String, Object> context = AiService.buildPlatformContext(finding(raw, "medium", null, null), raw);

    assertFalse(context.containsKey("fixed_version_hint"), "没有线索就不能编一个候选值");
    String gap = String.valueOf(context.get("fixed_version_gap"));
    assertTrue(gap.contains("上游未回填修复版本"), gap);
    assertTrue(gap.contains("目标位为空"), "要点明半截句的出处：“升级 X 至 ” 缺了宾语：" + gap);
    assertTrue(gap.contains("advisory"), "必须给出下一步动作：" + gap);
    assertTrue(String.valueOf(context.get("fixed_version_gap_note")).contains("不得止于"),
        "要明确禁止把“无法确定”当结论");
  }

  @Test
  void fixedVersionGapOmitsTemplateClauseWhenRecommendationIsFine() {
    Map<String, Object> raw = Map.of(
        "extra_data", Map.of("source", "osv-scanner", "fixed_version", ""),
        "recommendation", "升级 lodash 至 4.17.21 或更高版本");

    String gap = AiService.fixedVersionGap(raw);

    assertTrue(gap.contains("上游未回填修复版本"));
    assertFalse(gap.contains("目标位为空"), "建议句本身是完整的，就不要跟用户说模板有问题：" + gap);
  }

  /** 引擎常不把修复版本落进 fixed_version，但“before X”就写在标题/描述里。 */
  @Test
  void derivesFixedVersionHintFromText() {
    assertEquals("5.1.6", AiService.deriveFixedVersionHint("nanoid before 5.1.6 contains a loop", ""));
    assertEquals("4.17.21", AiService.deriveFixedVersionHint("", "fixed in 4.17.21 by upstream"));
    assertEquals("1.2.3.4", AiService.deriveFixedVersionHint("affected prior to 1.2.3.4", ""));
    assertEquals("2.0.1", AiService.deriveFixedVersionHint("建议升级到 2.0.1", ""));
    assertEquals("", AiService.deriveFixedVersionHint("没有边界信息", "里面也没有"));
  }

  /**
   * 关键的诚实性约束：结构化字段缺失就**照旧列进 missing_fields**，
   * 不能因为推出了 hint 就假装平台有该字段。
   */
  @Test
  void hintsFixedVersionWithoutPretendingItIsStructured() {
    Map<String, Object> raw = Map.of(
        "extra_data", Map.of("source", "osv-scanner"),
        "description", "nanoid (Nano ID) before 5.1.6 contains an infinite loop. - nanoid@3.3.12");
    FindingDto dto = new FindingDto(555L, 38L, 50L,
        "[OSV-Scanner] nanoid (Nano ID) before 5.1.6 contains an infinite loop",
        "high", "nanoid", "3.3.12", "OPEN", null, null, null, null, null,
        raw, List.of(), List.of(), null, null);

    Map<String, Object> context = AiService.buildPlatformContext(dto, raw);

    assertEquals("5.1.6", context.get("fixed_version_hint"));
    assertTrue(String.valueOf(context.get("fixed_version_hint_source")).contains("文本推导"));
    assertTrue(String.valueOf(context.get("fixed_version_hint_note")).contains("不得表述成平台已确认"));
    assertFalse(context.containsKey("fixed_version"), "不能把推导值当成结构化字段");
    assertTrue(((List<?>) context.get("missing_fields")).contains("fixed_version"),
        "结构化字段确实缺失，必须继续列出");
  }

  @Test
  void splitsEngineSourcesAndFlagsMultiEngine() {
    Map<String, Object> context = contextOf(Map.of("source", "osv-scanner+trivy"));
    assertEquals(List.of("osv-scanner", "trivy"), context.get("engine_sources"));
    assertEquals(Boolean.TRUE, context.get("multi_engine"));
  }

  @Test
  void reportsSingleEngineWithoutMultiFlag() {
    Map<String, Object> context = contextOf(Map.of("source", "guarddog"));
    assertEquals(List.of("guarddog"), context.get("engine_sources"));
    assertEquals(Boolean.FALSE, context.get("multi_engine"));
  }

  @Test
  void reachableWhenAnyUrlIsReachable() {
    Map<String, Object> context = contextOf(Map.of(
        "reachability", Map.of(
            "https://a", Map.of("is_reachable", false),
            "https://b", Map.of("is_reachable", true))));
    assertEquals("REACHABLE", context.get("reachability"));
  }

  @Test
  void unreachableWhenMapPresentButNothingReachable() {
    Map<String, Object> context = contextOf(Map.of(
        "reachability", Map.of("https://a", Map.of("is_reachable", false))));
    assertEquals("UNREACHABLE", context.get("reachability"));
    assertTrue(String.valueOf(context.get("reachability_note")).contains("不得因此判为无需修复"));
  }

  @Test
  void reachabilityFromOsvIsCalledFlag() {
    assertEquals("REACHABLE", contextOf(Map.of("is_called", true)).get("reachability"));
    assertEquals("UNREACHABLE", contextOf(Map.of("is_called", false)).get("reachability"));
  }

  @Test
  void unknownReachabilityIsListedAsMissing() {
    Map<String, Object> context = contextOf(Map.of("source", "trivy"));
    assertEquals("UNKNOWN", context.get("reachability"));
    assertTrue(((List<?>) context.get("missing_fields")).contains("reachability"));
  }

  @Test
  void listsEveryMissingPlatformFact() {
    List<?> missing = (List<?>) contextOf(Map.of("source", "trivy")).get("missing_fields");
    assertTrue(missing.contains("fixed_version"));
    assertTrue(missing.contains("dependency_path"));
    assertTrue(missing.contains("vex"));
    assertFalse(((List<?>) contextOf(Map.of(
        "source", "trivy", "fixed_version", "4.17.21", "pkg_path", "node_modules/lodash")).get("missing_fields"))
        .contains("fixed_version"));
  }

  @Test
  void includesVexAndSeverityWhenPresent() {
    Map<String, Object> raw = Map.of("extra_data", Map.of("source", "trivy", "fixed_version", "4.17.21"));
    Map<String, Object> context = AiService.buildPlatformContext(
        finding(raw, "CRITICAL", "NOT_AFFECTED", "该函数未被调用"), raw);
    assertEquals("NOT_AFFECTED", context.get("vex_status"));
    assertEquals("该函数未被调用", context.get("vex_justification"));
    assertEquals("CRITICAL", context.get("severity_platform"));
    assertFalse(((List<?>) context.get("missing_fields")).contains("vex"));
  }

  @Test
  void keepsRawJsonAndOverridesWithRelationalFields() {
    Map<String, Object> payload = AiService.buildPayload(finding(
        Map.of("severity", "low", "extra_data", Map.of("source", "trivy")), "HIGH", null, null));
    // raw 原样保留（检测器依赖其中的 rule_id / extra_data），关系型字段作为权威值覆盖
    assertEquals("HIGH", payload.get("severity"));
    assertEquals("lodash", payload.get("component_name"));
    assertEquals("4.17.20", payload.get("component_version"));
    assertTrue(payload.containsKey("platform_context"), "修复建议链路依赖平台口径块");
  }
}
