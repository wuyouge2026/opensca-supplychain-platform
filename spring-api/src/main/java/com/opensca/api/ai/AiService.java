package com.opensca.api.ai;

import com.opensca.api.finding.FindingDto;
import com.opensca.api.finding.FindingService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.system.AiConfigService;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * AI 分析服务（单一前门架构）。
 *
 * <p>职责边界：
 * <ol>
 *   <li><b>鉴权与租户判定在这里完成</b>：通过 {@link FindingService#getFinding(long)} 取发现，
 *       该查询已带租户过滤，跨租户或不存在一律 404（fail-closed）；</li>
 *   <li><b>分析在扫描服务完成</b>：按其负载调用内部端点
 *       {@code POST /api/internal/ai/suggestion}，携带内部共享凭据。</li>
 * </ol>
 *
 * <p>为什么按负载传递：Java 用 MySQL、扫描服务用扫描结果存储，两侧 finding id 不对应；
 * 传负载既复用了同一检测器，也避免引入跨服务的 id 映射（映射一旦错位会把 A 租户的
 * 分析结果返回给 B 租户）。
 */
@Service
public class AiService {

  private final FindingService findingService;
  private final ScannerBusinessClient scanner;
  private final AiConfigService aiConfigService;

  private static final Logger log = LoggerFactory.getLogger(AiService.class);

  public AiService(FindingService findingService, ScannerBusinessClient scanner,
      AiConfigService aiConfigService) {
    this.findingService = findingService;
    this.scanner = scanner;
    this.aiConfigService = aiConfigService;
  }

  /**
   * 对指定风险发现给出 AI 误报分析建议。
   *
   * @param findingId 本服务侧的风险发现 id
   * @return 扫描服务返回的分析结果（含 suggestion）
   */
  public Map<String, Object> suggestForFinding(long findingId) {
    FindingDto finding = findingService.getFinding(findingId);
    Map<String, Object> payload = buildPayload(finding);
    attachAiConfig(payload);
    return scanner.postMap("/internal/ai/suggestion", payload);
  }

  /**
   * 把平台 AI 配置随负载下发给扫描服务（修复缺陷 D11）。
   *
   * <p>为什么必须下发：扫描服务侧原实现在导入期就固定了检测器，既不读平台配置也不随配置更新，
   * 于是「风险详情 AI 建议」永远返回规则兜底的 0.5，而界面把它当成 AI 结论展示。
   * 配置随负载传递后，扫描服务能按当前激活的模型解析检测器，并在不可用时显式告知原因。
   */
  private void attachAiConfig(Map<String, Object> payload) {
    if (aiConfigService == null) {
      return;
    }
    try {
      Map<String, Object> config = aiConfigService.effectiveConfig();
      Map<String, Object> subset = new LinkedHashMap<>();
      for (String key : List.of("ai_enabled", "ai_model_path", "ai_threshold")) {
        if (config.containsKey(key)) {
          subset.put(key, config.get(key));
        }
      }
      if (!subset.isEmpty()) {
        payload.put("ai_config", subset);
      }
    } catch (Exception ex) {
      // 配置读取失败不能阻断分析：扫描服务会退回规则兜底并说明原因
      log.warn("读取 AI 配置失败，本次不下发 ai_config: {}", ex.getMessage());
    }
  }

  /**
   * 组装给检测器的负载。
   *
   * <p>{@code raw_json} 是扫描服务上报的原始 finding 结构（检测器依赖其中的 rule_id、
   * extra_data 等字段，修复建议依赖其 description/recommendation），
   * Java 侧关系型字段作为权威值覆盖同名项。
   *
   * <p>包内可见且无实例状态：修复建议链路复用同一份组装逻辑，避免两处口径逐渐漂移。
   *
   * @param finding 已通过租户校验的发现
   * @return 负载字典
   */
  static Map<String, Object> buildPayload(FindingDto finding) {
    Map<String, Object> raw = new LinkedHashMap<>();
    Map<String, Object> payload = new LinkedHashMap<>();
    if (finding.rawJson() != null) {
      raw.putAll(finding.rawJson());
      payload.putAll(finding.rawJson());
    }
    payload.put("finding_id", String.valueOf(finding.id()));
    payload.put("id", finding.id());
    if (finding.title() != null) {
      payload.put("title", finding.title());
    }
    if (finding.severity() != null) {
      payload.put("severity", finding.severity());
    }
    if (finding.componentName() != null) {
      payload.put("component_name", finding.componentName());
    }
    if (finding.componentVersion() != null) {
      payload.put("component_version", finding.componentVersion());
    }
    if (finding.status() != null) {
      payload.put("status", finding.status());
    }
    payload.put("platform_context", buildPlatformContext(finding, raw));
    return payload;
  }

  /**
   * 组装「平台口径」上下文块。
   *
   * <p>为什么需要它：{@code raw_json} 里是检测器的内部字段名（例如
   * {@code extra_data.reachability.<url>.is_reachable}），大模型只能靠猜——很容易把
   * “漏洞函数未被任何代码调用”误读成“不用修”。这里把平台自己的判读口径显式写出来，
   * 并把**确实缺失**的事实列成 {@code missing_fields}：让模型不必分辨“没有”与“没给它”。
   *
   * <p>字段名固定（提示词按名引用），改动等同于改提示词契约，需与提示词版本一并评审。
   *
   * @param finding 已通过租户校验的发现
   * @param raw     raw_json 解出的原始负载（可为空）
   * @return 平台口径块
   */
  static Map<String, Object> buildPlatformContext(FindingDto finding, Map<String, Object> raw) {
    Map<String, Object> context = new LinkedHashMap<>();
    Map<String, Object> extra = asMap(raw.get("extra_data"));
    List<String> missing = new ArrayList<>();

    // 引擎来源：多引擎命中时扫描侧用 “a+b” 表示（与 EnginePanels 同口径）
    List<String> engines = new ArrayList<>();
    Object source = extra.get("source");
    if (source != null) {
      for (String part : String.valueOf(source).split("\\+")) {
        String token = part.trim();
        if (!token.isEmpty()) {
          engines.add(token);
        }
      }
    }
    if (engines.isEmpty()) {
      missing.add("engine_source");
    }
    context.put("engine_sources", engines);
    context.put("multi_engine", engines.size() > 1);

    // 可达性：depreach 写 reachability.{url}.is_reachable，osv-scanner 写 is_called
    String verdict = reachabilityVerdict(extra);
    context.put("reachability", verdict);
    if ("UNKNOWN".equals(verdict)) {
      missing.add("reachability");
    } else if ("UNREACHABLE".equals(verdict)) {
      context.put("reachability_note",
          "扫描服务未发现该漏洞函数被调用：可利用性受限、优先级可下调；"
              + "但可达性分析存在假阴性，仍应按流程处置，不得因此判为无需修复。");
    } else {
      context.put("reachability_note", "扫描服务确认漏洞函数被项目代码调用：应优先修复。");
    }

    String fixed = str(extra.get("fixed_version"));
    if (fixed.isEmpty()) {
      missing.add("fixed_version");
      // 结构化字段缺失时，再从标题/描述里推导“修复边界”（如 before 5.1.6 ⇒ 5.1.6 已修复）。
      // 为什么值得做：osv-scanner 的 fix 常常没落进 extra_data.fixed_version（实测项目 50：
      // 53 条里 38 条为空串），但“before X”就写在标题里——数据明明在只读区，只因为
      // “禁止编造版本号”这道闸，模型只能答“数据不足”。这里把它抽成**带来源标注的候选值**。
      String hint = deriveFixedVersionHint(finding.title(), str(raw.get("description")));
      String hintSource = "从漏洞标题/描述文本推导（不是平台结构化字段）";
      if (hint.isEmpty()) {
        // 文本里找不到边界时再看上游引用链接：release tag（.../releases/tag/<pkg>@<ver>）
        // 是可解析且无歧义的修复版本来源。实测 finding 537：标题只写了
        // “the fix there was in - react-router@6.30.4”（那是当前已安装版本，不能当升级目标），
        // 真正指向修复的线索在 references 里的 react-router@7.18.0。
        hint = deriveFixedVersionFromReferences(extra.get("references"));
        if (!hint.isEmpty()) {
          hintSource = "从上游引用链接的 release tag 推导（不是平台结构化字段）";
        }
      }
      if (!hint.isEmpty()) {
        context.put("fixed_version_hint", hint);
        context.put("fixed_version_hint_source", hintSource);
        context.put("fixed_version_hint_note",
            "可据此给出升级目标，但必须注明“来自文本推导、需人工核对”，并继续把 fixed_version "
                + "列为缺失：不得表述成平台已确认的修复版本。");
      } else {
        context.put("fixed_version_gap", fixedVersionGap(raw));
        context.put("fixed_version_gap_note",
            "修复版本确实给不出来时不得止于“无法确定”：要引用 fixed_version_gap 说明缺口在哪，"
                + "并给出下一步动作（按组件 + 漏洞编号到上游 advisory / CHANGELOG 核对）。");
      }
    } else {
      context.put("fixed_version", fixed);
    }

    String path = str(extra.get("pkg_path"));
    if (path.isEmpty()) {
      missing.add("dependency_path");
    } else {
      context.put("dependency_path", path);
    }

    // VEX 是人工/上游给出的权威判定，与机器结论冲突时以它为准
    if (finding.vexStatus() != null && !finding.vexStatus().isBlank()) {
      context.put("vex_status", finding.vexStatus());
      if (finding.vexJustification() != null && !finding.vexJustification().isBlank()) {
        context.put("vex_justification", finding.vexJustification());
      }
      context.put("vex_note", "VEX 是权威判定，与机器结论冲突时以 VEX 为准。");
    } else {
      missing.add("vex");
    }

    context.put("severity_platform", finding.severity() == null ? "" : finding.severity());
    context.put("missing_fields", missing);
    context.put("missing_fields_note", missing.isEmpty()
        ? "平台侧事实齐备。"
        : "以上字段是平台里确实没有（不是没传给你）：⑤ 节需逐条写明缺少它们，并据此降低结论强度。");
    return context;
  }

  /** 可达性归一：REACHABLE / UNREACHABLE / UNKNOWN（UNKNOWN = 平台没给出结论）。 */
  private static String reachabilityVerdict(Map<String, Object> extra) {
    Object reach = extra.get("reachability");
    if (reach instanceof Map<?, ?> map && !map.isEmpty()) {
      for (Object value : map.values()) {
        if (value instanceof Map<?, ?> entry && Boolean.TRUE.equals(entry.get("is_reachable"))) {
          return "REACHABLE";
        }
      }
      return "UNREACHABLE";
    }
    Object called = extra.get("is_called");
    if (called instanceof Boolean flag) {
      return flag ? "REACHABLE" : "UNREACHABLE";
    }
    return "UNKNOWN";
  }

  /**
   * 修复边界的常见表述（中英）：{@code before 5.1.6} / {@code prior to 1.2.3} /
   * {@code fixed in 4.17.21} / {@code 升级到 2.0.1}。按顺序取第一个命中的。
   */
  private static final List<Pattern> FIXED_VERSION_HINTS = List.of(
      Pattern.compile("(?i)\\b(?:before|prior to|earlier than)\\s+v?(\\d+(?:\\.\\d+){1,3})"),
      Pattern.compile("(?i)\\bfixed in\\s+v?(\\d+(?:\\.\\d+){1,3})"),
      Pattern.compile("(?:升级到|升级至|修复版本[:：]?)\\s*v?(\\d+(?:\\.\\d+){1,3})"));

  /** release tag 里的版本：{@code .../releases/tag/react-router@7.18.0}。 */
  private static final Pattern RELEASE_TAG_VERSION =
      Pattern.compile("releases/tag/(?:[^/\\s]*?@)?v?(\\d+(?:\\.\\d+){1,3})");

  /**
   * 从标题/描述文本里推导“修复边界”。
   *
   * <p>为什么需要它：扫描引擎常常没把修复版本落进 {@code extra_data.fixed_version}（实测项目 50：
   * 53 条里 38 条该字段为空串），但“before 5.1.6”这种边界就写在标题里——数据明明在只读区，
   * 只因为多了“禁止编造版本号”这道闸，模型只能答“数据不足”。这里把它抽成**带来源标注的候选值**：
   * 模型既能给出可执行的升级目标，又不会把推导值说成平台结论。
   *
   * @param title       漏洞标题（可为空）
   * @param description 漏洞描述（可为空）
   * @return 推导出的版本号；无匹配时返回空串
   */
  static String deriveFixedVersionHint(String title, String description) {
    for (String text : new String[] {title, description}) {
      String source = text == null ? "" : text;
      for (Pattern pattern : FIXED_VERSION_HINTS) {
        Matcher matcher = pattern.matcher(source);
        if (matcher.find()) {
          return matcher.group(1);
        }
      }
    }
    return "";
  }

  /**
   * 从上游引用链接推导修复版本：只认 release tag（{@code .../releases/tag/<pkg>@<version>}）。
   *
   * <p>为什么需要它：references 是最接近“已发布修复版本”的事实。实测 finding 537 的
   * {@code extra_data.fixed_version} 是空串，标题写的是
   * “the fix there was in - react-router@6.30.4”——那是**当前已安装版本**（component_version
   * 就是 6.30.4），当成升级目标等于让用户原地不动；references 里的
   * {@code releases/tag/react-router@7.18.0} 才指向真正的修复版本。
   *
   * <p>**为什么不用 CHANGELOG 锚点**（如 {@code CHANGELOG.md#v7180}）：{@code v7180} 到底是
   * 7.18.0 还是 7.1.80 无法从字符串判定，猜错就是给用户一个错的升级目标——宁可不说。
   *
   * @param references 引用链接清单（可为 null 或含非字符串元素）
   * @return 推导出的版本号；无匹配时返回空串
   */
  static String deriveFixedVersionFromReferences(Object references) {
    if (!(references instanceof List<?> list)) {
      return "";
    }
    for (Object item : list) {
      Matcher matcher = RELEASE_TAG_VERSION.matcher(str(item));
      if (matcher.find()) {
        return matcher.group(1);
      }
    }
    return "";
  }

  /**
   * 说明“修复版本为什么给不出来”：缺口在哪 + 下一步去哪儿找。
   *
   * <p>为什么需要：只说“平台没有提供 fixed_version”对用户是死胡同（现场实况：助手答
   * “目标版本为空，不能确定应升级到哪个具体版本”）。缺口位置与下一步动作才是可执行的答案。
   */
  static String fixedVersionGap(Map<String, Object> raw) {
    String recommendation = str(raw == null ? null : raw.get("recommendation"));
    boolean templateTargetEmpty = recommendation.isBlank() || recommendation.endsWith("至");
    return "上游未回填修复版本"
        + (templateTargetEmpty ? "，且平台的升级建议模板目标位为空（形如“升级 X 至 ”）" : "")
        + "；请按「组件 + 漏洞编号」到上游 advisory / CHANGELOG / release tag 确认修复版本后再人工核对";
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> asMap(Object value) {
    return value instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
  }

  private static String str(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }
}