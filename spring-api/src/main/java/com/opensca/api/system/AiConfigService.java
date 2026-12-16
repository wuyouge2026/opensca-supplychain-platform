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
      List.of("ai_model_path", "llm_endpoint", "llm_model", "llm_audit_log_path");
  /** 布尔型配置键。 */
  private static final List<String> BOOLEAN_KEYS =
      List.of("ai_enabled", "llm_enabled", "llm_anonymize_paths");
  /** 数值型配置键。 */
  private static final List<String> NUMBER_KEYS =
      List.of("ai_threshold", "llm_temperature", "llm_timeout_seconds");
  /** 密钥键：只写不回显。 */
  static final String SECRET_KEY = "llm_api_key";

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
    auditService.record(actor != null ? actor.username() : "system",
        "UPDATE_AI_CONFIG", "ai_config", "-", detail);

    return present(rawConfig());
  }

  /** 读取原始配置（内部凭据调用扫描服务的通用配置存储）。 */
  private Map<String, Object> rawConfig() {
    Map<String, Object> stored = scanner.getMap("/system/config");
    return stored == null ? Map.of() : stored;
  }

  /** 构造脱敏视图：白名单字段 + hasLlmApiKey，绝不含密钥明文。 */
  private Map<String, Object> present(Map<String, Object> stored) {
    Map<String, Object> view = new LinkedHashMap<>();
    view.put("ai_enabled", booleanOrDefault(stored, "ai_enabled", false));
    view.put("ai_model_path", stringOrDefault(stored, "ai_model_path", "/models/chinese-roberta-wwm-ext"));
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