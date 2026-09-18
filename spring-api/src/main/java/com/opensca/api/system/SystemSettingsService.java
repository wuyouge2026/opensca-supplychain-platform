package com.opensca.api.system;

import com.opensca.api.auth.AuthService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.AdminGuard;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 系统运行配置（Token 有效期、审计日志开关）。
 *
 * <p>存储用 MySQL KV 表 {@code system_setting}：配置项会随功能增减，KV 表避免频繁改表结构；
 * 键位与取值由本类白名单校验，前端不能写任意键、任意值。
 *
 * <p>读取失败一律回落到环境变量/application.yml 的默认值（fail-safe）：配置表读不到
 * 不能把登录这类主流程拖挂；同时打 warn 日志，避免"静默降级"。
 */
@Service
public class SystemSettingsService {

  private static final Logger log = LoggerFactory.getLogger(SystemSettingsService.class);

  /** 键：登录 Token 有效期（小时）。 */
  public static final String TOKEN_HOURS = "token_hours";
  /** 键：审计日志总开关。 */
  public static final String AUDIT_LOG_ENABLED = "audit_log_enabled";

  static final int MIN_TOKEN_HOURS = 1;
  static final int MAX_TOKEN_HOURS = 720;

  /** 登录链路每次读库会放大 DB 压力，缓存 60 秒足够让改动及时生效。 */
  private static final long CACHE_TTL_MS = 60_000L;

  private final JdbcTemplate jdbcTemplate;
  private final AppProperties properties;

  private volatile Map<String, String> cache = Map.of();
  private volatile long cacheExpiresAt = 0L;

  public SystemSettingsService(JdbcTemplate jdbcTemplate, AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.properties = properties;
  }

  /**
   * 读取系统配置（仅管理员）。
   *
   * @return 可下发前端的配置视图
   */
  public Map<String, Object> read() {
    AdminGuard.requireAdmin();
    return present(raw());
  }

  /**
   * 更新系统配置（仅管理员），只接受白名单键。
   *
   * @param payload 待更新字段
   * @return 更新后的配置视图
   */
  @Transactional
  public Map<String, Object> update(Map<String, Object> payload) {
    AdminGuard.requireAdmin();
    if (payload == null || payload.isEmpty()) {
      throw new IllegalArgumentException("请求体不能为空");
    }
    Map<String, String> toSave = new LinkedHashMap<>();
    if (payload.containsKey(TOKEN_HOURS)) {
      toSave.put(TOKEN_HOURS, String.valueOf(parseTokenHours(payload.get(TOKEN_HOURS))));
    }
    if (payload.containsKey(AUDIT_LOG_ENABLED)) {
      toSave.put(AUDIT_LOG_ENABLED, String.valueOf(parseBoolean(payload.get(AUDIT_LOG_ENABLED))));
    }
    if (toSave.isEmpty()) {
      throw new IllegalArgumentException("没有可更新的系统配置项");
    }
    toSave.forEach(this::save);
    invalidateCache();
    return present(raw());
  }

  /**
   * 登录签发的 Token 有效期（小时）。
   *
   * @return 配置值；未配置或非法时回落 {@code opensca.auth.token-hours}
   */
  public int tokenHours() {
    Integer value = intValue(current().get(TOKEN_HOURS));
    if (value == null || value < MIN_TOKEN_HOURS || value > MAX_TOKEN_HOURS) {
      return properties.getAuth().getTokenHours();
    }
    return value;
  }

  /**
   * 审计日志总开关。
   *
   * @return 未配置时默认开启（审计默认留痕，关闭必须显式操作）
   */
  public boolean auditLogEnabled() {
    Boolean value = booleanValue(current().get(AUDIT_LOG_ENABLED));
    return value == null || value;
  }

  /** 构造下发视图：不回传内部存储细节，只给前端要用的项。 */
  private Map<String, Object> present(Map<String, String> stored) {
    Map<String, Object> view = new LinkedHashMap<>();
    view.put(TOKEN_HOURS, tokenHours());
    view.put(AUDIT_LOG_ENABLED, auditLogEnabled());
    // JWT 签名密钥由部署方通过环境变量注入，只用于展示"是否已配置"，永远不落库、不回显
    view.put("jwtSecretConfigured",
        properties.getAuth().getJwtSecret() != null && !properties.getAuth().getJwtSecret().isBlank());
    return view;
  }

  /** 读取全部配置；异常时返回空表并回落默认值（调用方各自兜底）。 */
  private Map<String, String> raw() {
    Map<String, String> values = new LinkedHashMap<>();
    jdbcTemplate.query("SELECT setting_key, setting_value FROM system_setting",
        (rs) -> { values.put(rs.getString("setting_key"), rs.getString("setting_value")); });
    return values;
  }

  /** 带 TTL 的读取；DB 不可用时用空表触发默认值，并留下可排查的日志。 */
  private Map<String, String> current() {
    long now = System.currentTimeMillis();
    if (now < cacheExpiresAt) {
      return cache;
    }
    try {
      Map<String, String> loaded = raw();
      cache = loaded;
      cacheExpiresAt = now + CACHE_TTL_MS;
      return loaded;
    } catch (DataAccessException ex) {
      log.warn("读取系统配置失败，本次回落环境变量默认值: {}", ex.getMessage());
      cacheExpiresAt = now + CACHE_TTL_MS;
      cache = Map.of();
      return cache;
    }
  }

  private void save(String key, String value) {
    jdbcTemplate.update("""
        INSERT INTO system_setting (setting_key, setting_value) VALUES (?, ?)
        ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
        """, key, value);
  }

  private void invalidateCache() {
    cacheExpiresAt = 0L;
  }

  private int parseTokenHours(Object value) {
    Integer parsed = intValue(value == null ? null : String.valueOf(value));
    if (parsed == null || parsed < MIN_TOKEN_HOURS || parsed > MAX_TOKEN_HOURS) {
      throw new IllegalArgumentException(
          "Token 有效期必须是 " + MIN_TOKEN_HOURS + "-" + MAX_TOKEN_HOURS + " 之间的整数（小时）");
    }
    return parsed;
  }

  private boolean parseBoolean(Object value) {
    Boolean parsed = booleanValue(value == null ? null : String.valueOf(value));
    if (parsed == null) {
      throw new IllegalArgumentException("审计日志开关必须是 true 或 false");
    }
    return parsed;
  }

  private Integer intValue(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    try {
      return Integer.valueOf(raw.trim());
    } catch (NumberFormatException ex) {
      return null;
    }
  }

  private Boolean booleanValue(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    String text = raw.trim();
    if ("true".equalsIgnoreCase(text)) {
      return Boolean.TRUE;
    }
    if ("false".equalsIgnoreCase(text)) {
      return Boolean.FALSE;
    }
    return null;
  }

  /** 供审计使用：当前登录管理员。 */
  AuthService.SessionUser requireAdmin() {
    return AdminGuard.requireAdmin();
  }
}
