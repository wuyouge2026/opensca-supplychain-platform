package com.opensca.api.system;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * AI 大模型配置（单一前门架构下的管理员配置接口）。
 *
 * <p>配置本体存放在扫描服务的通用配置存储（{@code system_config}，经内部凭据访问），
 * 因为真正消费这些参数的是扫描服务与扫描任务；本服务只做三件事：
 * <ol>
 *   <li><b>鉴权与授权</b>：仅管理员可读写（非管理员 403）；</li>
 *   <li><b>字段白名单</b>：只允许 AI 相关键进出，避免把整个 system_config 暴露或改写；</li>
 *   <li><b>密钥保护</b>：{@code llm_api_key} <b>只写不回显</b>（读取时只返回是否已配置），
 *       缺省表示保持不变，空串表示清除；审计只记录字段名与是否变更，绝不记录值。</li>
 * </ol>
 *
 * <p>这些配置是<b>扫描任务的默认值来源</b>：{@code ScanService} 创建任务时回填，
 * 使全局配置真正生效（此前 LLM 参数在链路中完全未被传递）。
 */
@Service
public class AiConfigService {

  /** 字符串型配置键。 */
  private static final List<String> STRING_KEYS =
      List.of("ai_model_path", "fp_model_path", "llm_endpoint", "llm_model", "llm_audit_log_path");
  /** 布尔型配置键。 */
  private static final List<String> BOOLEAN_KEYS =
      List.of("ai_enabled", "llm_enabled", "llm_anonymize_paths");
  /** 数值型配置键。 */
  private static final List<String> NUMBER_KEYS =
      List.of("ai_threshold", "llm_temperature", "llm_timeout_seconds");
  /** 密钥键：只写不回显。 */
  static final String SECRET_KEY = "llm_api_key";

  /** 模型通道的存储键（system_config；V36 工具栏批次）。 */
  public static final String CHANNELS_KEY = "ai.copilot.model_channels";
  /** 模型通道的请求/视图字段名（{@code update} 的 payload 键与 {@code present} 的视图键）。 */
  public static final String CHANNELS_FIELD = "model_channels";
  /**
   * 通道 apiKey 的「保持原值」掩码（前端视图与回传共用）。
   *
   * <p>P0 修复（2026-12-17，docs/superpowers/specs/2026-12-17-audit-platform-admin.md）：
   * 此前 {@code normalizeChannels} 把前端回传的掩码当作新密钥原样落库，导致任何一次
   * 通道编辑都会把已存密钥覆盖成字面 "***"（数据丢失）。修复后掩码只表示
   * 「保持已存密钥」，真实明文永远不出后端。代价：真实密钥恰好等于 "***" 无法表达，
   * 属可接受取舍（与视图掩码语义一致）。
   */
  public static final String KEY_MASK = "***";
  /** 通道 JSON 的字符上限（防呆：一份失控的配置不该写穿 system_config）。 */
  static final int CHANNELS_MAX_JSON_CHARS = 64 * 1024;

  private static final int MAX_TEXT_LENGTH = 500;
  private static final int MAX_SECRET_LENGTH = 4096;

  private final ScannerBusinessClient scanner;
  private final AuditService auditService;

  public AiConfigService(ScannerBusinessClient scanner, AuditService auditService) {
    this.scanner = scanner;
    this.auditService = auditService;
  }

  /**
   * 读取 AI 配置（管理员）。
   *
   * @return 已脱敏的配置视图（不含密钥明文，只含 {@code hasLlmApiKey}）
   */
  public Map<String, Object> read() {
    requireAdmin();
    return present(rawConfig());
  }

  /**
   * 取生效配置（内部使用，不做管理员校验、保留密钥明文，供扫描任务回填）。
   *
   * @return 原始配置字典
   */
  public Map<String, Object> effectiveConfig() {
    return rawConfig();
  }

  /**
   * 更新 AI 配置（管理员）。
   *
   * @param payload 待更新字段；{@code llm_api_key} 缺省=保持不变，空串=清除
   * @return 更新后的脱敏配置视图
   */
  public Map<String, Object> update(Map<String, Object> payload) {
    AuthService.SessionUser actor = requireAdmin();
    if (payload == null || payload.isEmpty()) {
      throw new IllegalArgumentException("请求体不能为空");
    }

    Map<String, Object> toSave = new LinkedHashMap<>();
    boolean keyTouched = payload.containsKey(SECRET_KEY);
    String newKey = keyTouched && payload.get(SECRET_KEY) != null
        ? String.valueOf(payload.get(SECRET_KEY)).trim()
        : "";
    if (keyTouched) {
      // 有值=设置，空串=显式清除
      toSave.put(SECRET_KEY, truncate(newKey, MAX_SECRET_LENGTH, "llm_api_key"));
    }
    for (String key : STRING_KEYS) {
      if (payload.containsKey(key)) {
        toSave.put(key, normalizeString(key, payload.get(key)));
      }
    }
    for (String key : BOOLEAN_KEYS) {
      if (payload.containsKey(key)) {
        toSave.put(key, toBoolean(key, payload.get(key)));
      }
    }
    for (String key : NUMBER_KEYS) {
      if (payload.containsKey(key)) {
        toSave.put(key, toNumber(key, payload.get(key)));
      }
    }
    // 模型通道（V36）：JSON 文本进 → 解析、校验、归一化后结构化存出。
    // 请求字段名用 model_channels（与视图键一致），存储键是 CHANNELS_KEY（含命名空间前缀）。
    // 校验在任何写入之前完成：坏配置宁可让管理员当场改，也不落一份半成品进 system_config。
    // P0 修复（掩码回写）：归一化需要已存通道做「***=保持原值」的还原，故先读存量。
    if (payload.containsKey(CHANNELS_FIELD)) {
      toSave.put(CHANNELS_KEY,
          normalizeChannels(payload.get(CHANNELS_FIELD), storedChannels(rawConfig())));
    }
    if (toSave.isEmpty()) {
      throw new IllegalArgumentException("没有可更新的 AI 配置项");
    }
    validate(toSave);

    scanner.putMap("/system/config", toSave);

    // 审计只记录字段名与密钥动作，不记录任何配置值
    List<String> fields = new ArrayList<>(toSave.keySet());
    Map<String, Object> detail = new LinkedHashMap<>();
    detail.put("fields", String.join(",", fields));
    detail.put("apiKeySet", keyTouched && !newKey.isEmpty());
    detail.put("apiKeyCleared", keyTouched && newKey.isEmpty());
    if (toSave.containsKey(CHANNELS_KEY)) {
      detail.put("modelChannelsUpdated", true);
    }
    auditService.record(actor != null ? actor.username() : "system",
        "UPDATE_AI_CONFIG", "ai_config", "-", detail);

    return present(rawConfig());
  }

  /**
   * 解析管理员提交的通道 JSON 文本 → 结构化通道清单（供 {@code system_config} 存放）。
   *
   * <p>校验（fail-closed，任何一条不过都整体拒绝，绝不截断或半存）：
   * <ul>
   *   <li>必须是 JSON 数组；每个元素必须是对象；</li>
   *   <li>每条 {@code id}/{@code name}/{@code endpoint}/{@code model} 必填非空，
   *       id 全集内唯一（id 是前端选择器与 {@link #resolveChannel} 的主键）；</li>
   *   <li>endpoint 仅 http(s)；</li>
   *   <li>enabled 缺省 false（新通道默认不生效，管理员显式打开）；</li>
   *   <li>apiKey 可空（空 = 回落全局密钥，见 {@link #resolveChannel}）；
   *       <b>掩码 {@value #KEY_MASK} = 保持该 id 已存的密钥原值</b>（P0 修复，2026-12-17）：
   *       前端把视图掩码原样回传表示「未改密钥」，此时还原已存明文，绝不落字面掩码——
   *       无已存密钥（新通道或原值为空）时掩码按空处理。明文密钥照常替换。</li>
   *   <li>整体 JSON ≤ {@link #CHANNELS_MAX_JSON_CHARS}（防呆上限）。</li>
   * </ul>
   *
   * @param raw 管理员提交的 JSON 文本（前端 v1 是一个 JSON 文本域）
   * @param existing 当前存储中的通道清单（用于「*** = 保持原值」的还原；可为空清单）
   * @return 归一化后的通道列表（保持声明顺序）
   */
  private List<Map<String, Object>> normalizeChannels(Object raw,
      List<Map<String, Object>> existing) {
    // 已存通道按 id 建索引：掩码还原只对「同 id 且已存密钥非空」生效
    Map<String, String> existingKeys = new LinkedHashMap<>();
    for (Map<String, Object> channel : existing) {
      String id = String.valueOf(channel.getOrDefault("id", "")).trim();
      String key = String.valueOf(channel.getOrDefault("apiKey", "")).trim();
      if (!id.isEmpty()) {
        existingKeys.put(id, key);
      }
    }
    if (raw == null) {
      throw new IllegalArgumentException("model_channels 不能为空（传空数组即清空通道）");
    }
    String text = String.valueOf(raw).trim();
    if (text.length() > CHANNELS_MAX_JSON_CHARS) {
      throw new IllegalArgumentException(
          "model_channels 超长（上限 " + CHANNELS_MAX_JSON_CHARS + " 字符）");
    }
    com.fasterxml.jackson.databind.ObjectMapper mapper =
        new com.fasterxml.jackson.databind.ObjectMapper();
    List<Map<String, Object>> parsed;
    try {
      parsed = mapper.readValue(text, mapper.getTypeFactory()
          .constructCollectionType(java.util.List.class, LinkedHashMap.class));
    } catch (Exception ex) {
      throw new IllegalArgumentException("model_channels 不是合法的 JSON 数组：" + ex.getMessage());
    }
    java.util.Set<String> seenIds = new java.util.HashSet<>();
    List<Map<String, Object>> normalized = new ArrayList<>(parsed.size());
    for (Map<String, Object> item : parsed) {
      String id = textOf(item.get("id"));
      String name = textOf(item.get("name"));
      String endpoint = textOf(item.get("endpoint"));
      String model = textOf(item.get("model"));
      if (id.isEmpty()) {
        throw new IllegalArgumentException("model_channels 存在缺少 id 的通道");
      }
      if (!seenIds.add(id)) {
        throw new IllegalArgumentException("model_channels 存在重复的通道 id：" + id);
      }
      if (name.isEmpty()) {
        throw new IllegalArgumentException("通道 " + id + " 缺少 name");
      }
      if (endpoint.isEmpty()) {
        throw new IllegalArgumentException("通道 " + id + " 缺少 endpoint");
      }
      if (!endpoint.startsWith("http://") && !endpoint.startsWith("https://")) {
        throw new IllegalArgumentException("通道 " + id + " 的 endpoint 仅支持 http(s) 地址");
      }
      if (model.isEmpty()) {
        throw new IllegalArgumentException("通道 " + id + " 缺少 model");
      }
      if (id.length() > MAX_TEXT_LENGTH || name.length() > MAX_TEXT_LENGTH
          || endpoint.length() > MAX_TEXT_LENGTH || model.length() > MAX_TEXT_LENGTH) {
        throw new IllegalArgumentException(
            "通道 " + id + " 的字段超长（上限 " + MAX_TEXT_LENGTH + " 字符）");
      }
      Map<String, Object> channel = new LinkedHashMap<>();
      channel.put("id", id);
      channel.put("name", name);
      channel.put("endpoint", endpoint);
      channel.put("model", model);
      // 掩码还原（P0 修复）：*** = 保持该 id 已存密钥；无已存密钥 → 按空（回落全局）。
      // 明文（含空串 = 显式清除）照常落库；已存明文绝不出后端，掩码只进不出。
      String apiKey = textOf(item.get("apiKey"));
      if (KEY_MASK.equals(apiKey)) {
        apiKey = existingKeys.getOrDefault(id, "");
      }
      channel.put("apiKey", apiKey);
      channel.put("enabled", Boolean.TRUE.equals(item.get("enabled"))
          || "true".equalsIgnoreCase(textOf(item.get("enabled"))));
      normalized.add(channel);
    }
    return normalized;
  }

  private static String textOf(Object value) {
    return value == null ? "" : String.valueOf(value).trim();
  }

  /**
   * 解析存储中的通道清单（宽容读取：坏 JSON / 非数组 → 空清单）。
   *
   * <p>存储值可能是 JSON 文本（本服务 {@code update} 之前的落库形态）或已结构化的列表
   * （本服务写入后的形态），两种都接受。
   */
  private List<Map<String, Object>> storedChannels(Map<String, Object> stored) {
    Object value = stored.get(CHANNELS_KEY);
    if (value == null) {
      return List.of();
    }
    if (value instanceof List<?> list) {
      return list.stream()
          .filter(item -> item instanceof Map<?, ?>)
          .map(item -> {
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) item;
            return map;
          })
          .toList();
    }
    try {
      com.fasterxml.jackson.databind.ObjectMapper mapper =
          new com.fasterxml.jackson.databind.ObjectMapper();
      return mapper.readValue(String.valueOf(value), mapper.getTypeFactory()
          .constructCollectionType(java.util.List.class, LinkedHashMap.class));
    } catch (Exception ex) {
      // 配置损坏不拖垮 AI 配置页：按空清单处理，错误在保存时可见
      return List.of();
    }
  }

  /**
   * 通道的脱敏视图（P0 修复，2026-12-17）：密钥明文依旧绝不回显——
   * 有密钥 → {@code apiKey} 掩码为 {@value #KEY_MASK} 且 {@code hasKey=true}；
   * 无密钥 → {@code apiKey} 为空串且 {@code hasKey=false}，不再伪装成掩码。
   * 前端凭 {@code hasKey} 展示「已配置/未配置密钥」，凭掩码回传「保持原值」。
   */
  private static Map<String, Object> channelView(Map<String, Object> channel) {
    boolean hasKey = !String.valueOf(channel.getOrDefault("apiKey", "")).isBlank();
    Map<String, Object> view = new LinkedHashMap<>();
    view.put("id", channel.get("id"));
    view.put("name", channel.get("name"));
    view.put("endpoint", channel.get("endpoint"));
    view.put("model", channel.get("model"));
    view.put("apiKey", hasKey ? KEY_MASK : "");
    view.put("hasKey", hasKey);
    view.put("enabled", Boolean.TRUE.equals(channel.get("enabled")));
    return view;
  }

  /**
   * 按通道 id 取该通道的生效调用参数（内部使用，含密钥明文）。
   *
   * <p>语义：<b>回退而不是报错</b>——通道 id 缺失/为空/不存在/已停用时返回 {@code null}，
   * 调用方（CopilotService）回落全局默认配置；通道存在且启用但未配 apiKey 时，密钥回落
   * 全局密钥（通道通常只是换 endpoint/model，全局密钥是同一家供应商的常见部署）。
   *
   * @param channelId 通道 id（可空）
   * @return {@code {id, name, endpoint, model, apiKey}}；通道不可用时返回 {@code null}
   */
  public Map<String, Object> resolveChannel(String channelId) {
    String id = channelId == null ? "" : channelId.trim();
    if (id.isEmpty()) {
      return null;
    }
    Map<String, Object> stored = rawConfig();
    for (Map<String, Object> channel : storedChannels(stored)) {
      if (!id.equals(String.valueOf(channel.get("id")).trim())) {
        continue;
      }
      if (!Boolean.TRUE.equals(channel.get("enabled"))) {
        return null;
      }
      Map<String, Object> resolved = new LinkedHashMap<>();
      resolved.put("id", id);
      resolved.put("name", String.valueOf(channel.get("name")));
      resolved.put("endpoint", String.valueOf(channel.get("endpoint")));
      resolved.put("model", String.valueOf(channel.get("model")));
      String apiKey = String.valueOf(channel.getOrDefault("apiKey", "")).trim();
      resolved.put("apiKey", apiKey.isEmpty()
          ? String.valueOf(stored.getOrDefault(SECRET_KEY, ""))
          : apiKey);
      return resolved;
    }
    return null;
  }

  /**
   * 读取原始配置（内部凭据调用扫描服务的通用配置存储）。
   *
   * <p>走服务间内部端点而不是业务端点 {@code /system/config}：后者按当前用户角色判权
   * （要求管理员），而扫描派发 / Copilot 状态是普通用户路径，必须能读到生效配置。
   */
  private Map<String, Object> rawConfig() {
    Map<String, Object> stored = scanner.getInternalMap("/internal/system/config");
    return stored == null ? Map.of() : stored;
  }

  /** 构造脱敏视图：白名单字段 + hasLlmApiKey，绝不含密钥明文。 */
  private Map<String, Object> present(Map<String, Object> stored) {
    Map<String, Object> view = new LinkedHashMap<>();
    view.put("ai_enabled", booleanOrDefault(stored, "ai_enabled", false));
    view.put("ai_model_path", stringOrDefault(stored, "ai_model_path", "/models/chinese-roberta-wwm-ext"));
    view.put("fp_model_path", stringOrDefault(stored, "fp_model_path", ""));
    view.put("ai_threshold", numberOrDefault(stored, "ai_threshold", 0.8));
    view.put("llm_enabled", booleanOrDefault(stored, "llm_enabled", false));
    view.put("llm_endpoint", stringOrDefault(stored, "llm_endpoint",
        "https://api.deepseek.com/v1/chat/completions"));
    view.put("llm_model", stringOrDefault(stored, "llm_model", ""));
    view.put("llm_temperature", numberOrDefault(stored, "llm_temperature", 0.2));
    view.put("llm_timeout_seconds", numberOrDefault(stored, "llm_timeout_seconds", 60));
    // 数据外发防护（2026-12-16）：默认开启路径匿名化——默认 endpoint 是外部 LLM，
    // 客户源码路径/文件名不得默认外发；配置里显式设过 false 的用户保持 false。
    view.put("llm_anonymize_paths", booleanOrDefault(stored, "llm_anonymize_paths", true));
    view.put("llm_audit_log_path", stringOrDefault(stored, "llm_audit_log_path", ""));
    view.put("hasLlmApiKey", !String.valueOf(stored.getOrDefault(SECRET_KEY, "")).isBlank());
    // 模型通道（V36）：掩码视图——apiKey 恒为 ***，密钥明文绝不回显
    view.put("model_channels", storedChannels(stored).stream()
        .map(AiConfigService::channelView)
        .toList());
    return view;
  }

  private AuthService.SessionUser requireAdmin() {
    return com.opensca.api.security.AdminGuard.requireAdmin();
  }
  private String normalizeString(String key, Object value) {
    String text = value == null ? "" : String.valueOf(value).trim();
    return truncate(text, MAX_TEXT_LENGTH, key);
  }

  private String truncate(String text, int max, String key) {
    if (text.length() > max) {
      throw new IllegalArgumentException(key + " 超长（上限 " + max + " 字符）");
    }
    return text;
  }

  private boolean toBoolean(String key, Object value) {
    if (value instanceof Boolean bool) {
      return bool;
    }
    String text = value == null ? "" : String.valueOf(value).trim();
    if ("true".equalsIgnoreCase(text) || "1".equals(text)) {
      return true;
    }
    if ("false".equalsIgnoreCase(text) || "0".equals(text) || text.isEmpty()) {
      return false;
    }
    throw new IllegalArgumentException(key + " 需要布尔值");
  }

  private double toNumber(String key, Object value) {
    if (value instanceof Number number) {
      return number.doubleValue();
    }
    try {
      return Double.parseDouble(String.valueOf(value).trim());
    } catch (NumberFormatException ex) {
      throw new IllegalArgumentException(key + " 需要数值");
    }
  }

  /** 取值范围与格式校验（防御性：不信任前端输入）。 */
  private void validate(Map<String, Object> candidate) {
    if (candidate.containsKey("ai_threshold")) {
      double value = ((Number) candidate.get("ai_threshold")).doubleValue();
      if (value < 0 || value > 1) {
        throw new IllegalArgumentException("ai_threshold 需在 0~1 之间");
      }
    }
    if (candidate.containsKey("llm_temperature")) {
      double value = ((Number) candidate.get("llm_temperature")).doubleValue();
      if (value < 0 || value > 2) {
        throw new IllegalArgumentException("llm_temperature 需在 0~2 之间");
      }
    }
    if (candidate.containsKey("llm_timeout_seconds")) {
      double value = ((Number) candidate.get("llm_timeout_seconds")).doubleValue();
      if (value < 1 || value > 600) {
        throw new IllegalArgumentException("llm_timeout_seconds 需在 1~600 之间");
      }
    }
    if (candidate.containsKey("llm_endpoint")) {
      String endpoint = String.valueOf(candidate.get("llm_endpoint"));
      if (!endpoint.isEmpty()
          && !endpoint.startsWith("http://")
          && !endpoint.startsWith("https://")) {
        throw new IllegalArgumentException("llm_endpoint 仅支持 http(s) 地址");
      }
    }
  }

  private boolean booleanOrDefault(Map<String, Object> stored, String key, boolean fallback) {
    Object value = stored.get(key);
    if (value == null) {
      return fallback;
    }
    if (value instanceof Boolean bool) {
      return bool;
    }
    return "true".equalsIgnoreCase(String.valueOf(value));
  }

  private String stringOrDefault(Map<String, Object> stored, String key, String fallback) {
    Object value = stored.get(key);
    if (value == null) {
      return fallback;
    }
    String text = String.valueOf(value);
    return text.isEmpty() && !fallback.isEmpty() ? fallback : text;
  }

  private double numberOrDefault(Map<String, Object> stored, String key, double fallback) {
    Object value = stored.get(key);
    if (value instanceof Number number) {
      return number.doubleValue();
    }
    try {
      return value == null ? fallback : Double.parseDouble(String.valueOf(value));
    } catch (NumberFormatException ex) {
      return fallback;
    }
  }
}