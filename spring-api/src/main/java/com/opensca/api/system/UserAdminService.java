package com.opensca.api.system;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.AdminGuard;
import com.opensca.api.security.TenantContext;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 平台用户管理（仅管理员）。
 *
 * <p>安全约定：
 * <ul>
 *   <li>只返回 {@code password_hash} 以外的字段，哈希永不出库；</li>
 *   <li>口令一律走 {@link PasswordEncoder}（BCrypt），不接受明文存储；</li>
 *   <li>新用户归属当前管理员所在租户，避免凭空产生"无租户用户"导致越权或数据不可见；</li>
 *   <li>不允许修改自己的角色/启用状态，且必须至少保留一个启用的管理员，
 *       防止一次误操作把系统锁死；</li>
 *   <li>删除语义为"停用"（{@code enabled=false}）而不是物理删除：审计与历史数据仍需要引用用户。</li>
 * </ul>
 */
@Service
public class UserAdminService {

  private static final Set<String> ROLES = Set.of("ADMIN", "USER");
  private static final int MIN_PASSWORD_LENGTH = 8;
  private static final int MAX_DISPLAY_NAME_LENGTH = 120;

  private final JdbcTemplate jdbcTemplate;
  private final PasswordEncoder passwordEncoder;

  public UserAdminService(JdbcTemplate jdbcTemplate, PasswordEncoder passwordEncoder) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
  }

  /** 用户列表（管理员）。 */
  public List<Map<String, Object>> list() {
    AdminGuard.requireAdmin();
    return jdbcTemplate.query("""
        SELECT id, username, display_name, role, enabled, tenant_id, created_at, updated_at
        FROM sys_user
        ORDER BY id ASC
        """, (rs, rowNum) -> {
      Map<String, Object> user = new LinkedHashMap<>();
      user.put("id", rs.getLong("id"));
      user.put("username", rs.getString("username"));
      user.put("displayName", rs.getString("display_name"));
      user.put("role", rs.getString("role"));
      user.put("enabled", rs.getBoolean("enabled"));
      long tenantId = rs.getLong("tenant_id");
      user.put("tenantId", rs.wasNull() ? null : tenantId);
      user.put("createdAt", instant(rs.getTimestamp("created_at")));
      user.put("updatedAt", instant(rs.getTimestamp("updated_at")));
      return user;
    });
  }

  /**
   * 新建用户（管理员）。
   *
   * @param username    登录名，唯一
   * @param password    初始口令（明文仅在本次请求内使用，落库前哈希）
   * @param displayName 显示名，留空时取登录名
   * @param role        ADMIN / USER，留空时取 USER
   * @param enabled     是否启用，留空时启用
   * @return 新建用户（不含口令哈希）
   */
  @Transactional
  public Map<String, Object> create(String username, String password, String displayName, String role, Boolean enabled) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    String login = requireUsername(username);
    String secret = requirePassword(password);
    String name = normalizeDisplayName(displayName, login);
    String normalizedRole = normalizeRole(role);
    boolean active = enabled == null || enabled;
    Long tenantId = actor != null ? actor.tenantId() : null;
    if (tenantId == null) {
      // 没有租户的用户会看不到任何业务数据，也会绕过租户过滤，因此拒绝创建
      throw new IllegalArgumentException("当前管理员未绑定租户，无法创建用户");
    }

    jdbcTemplate.update("""
        INSERT INTO sys_user (username, password_hash, display_name, role, enabled, tenant_id)
        VALUES (?, ?, ?, ?, ?, ?)
        """, login, passwordEncoder.encode(secret), name, normalizedRole, active, tenantId);

    Long id = jdbcTemplate.queryForObject(
        "SELECT id FROM sys_user WHERE username = ?", Long.class, login);
    return getById(id);
  }

  /**
   * 更新用户（管理员）。字段为 {@code null} 表示不修改。
   *
   * @param id          用户 ID
   * @param displayName 显示名
   * @param role        角色
   * @param enabled     是否启用
   * @param password    新口令（留空表示不改）
   * @return 更新后的用户（不含口令哈希）
   */
  @Transactional
  public Map<String, Object> update(long id, String displayName, String role, Boolean enabled, String password) {
    AuthService.SessionUser actor = AdminGuard.requireAdmin();
    Map<String, Object> current = getById(id);
    boolean self = actor != null && actor.id() == id;

    if (self && (role != null || enabled != null)) {
      throw new IllegalArgumentException("不能修改自己的角色或启用状态，请由其他管理员操作");
    }

    List<String> assignments = new ArrayList<>();
    List<Object> params = new ArrayList<>();
    if (displayName != null) {
      assignments.add("display_name = ?");
      params.add(normalizeDisplayName(displayName, String.valueOf(current.get("username"))));
    }
    if (role != null) {
      assignments.add("role = ?");
      params.add(normalizeRole(role));
    }
    if (enabled != null) {
      assignments.add("enabled = ?");
      params.add(enabled);
    }
    if (password != null && !password.isBlank()) {
      assignments.add("password_hash = ?");
      params.add(passwordEncoder.encode(requirePassword(password)));
    }
    if (assignments.isEmpty()) {
      throw new IllegalArgumentException("没有可更新的用户字段");
    }

    // 兜底：不能让系统失去最后一个启用状态的管理员
    boolean losesAdmin = (role != null && !"ADMIN".equals(normalizeRole(role)))
        || Boolean.FALSE.equals(enabled);
    if (losesAdmin && countOtherEnabledAdmins(id) == 0) {
      throw new IllegalArgumentException("必须至少保留一个启用状态的管理员");
    }

    params.add(id);
    jdbcTemplate.update("UPDATE sys_user SET " + String.join(", ", assignments) + " WHERE id = ?", params.toArray());
    return getById(id);
  }

  private Map<String, Object> getById(long id) {
    List<Map<String, Object>> users = list();
    return users.stream()
        .filter((user) -> ((Number) user.get("id")).longValue() == id)
        .findFirst()
        .orElseThrow(() -> new NotFoundException("用户不存在: " + id));
  }

  private int countOtherEnabledAdmins(long excludeId) {
    Integer count = jdbcTemplate.queryForObject("""
        SELECT COUNT(*) FROM sys_user
        WHERE enabled = 1 AND UPPER(role) = 'ADMIN' AND id <> ?
        """, Integer.class, excludeId);
    return count == null ? 0 : count;
  }

  private String requireUsername(String username) {
    String value = username == null ? "" : username.trim();
    if (!value.matches("[A-Za-z0-9._-]{3,64}")) {
      throw new IllegalArgumentException("用户名只能是 3-64 位字母、数字、点、下划线或连字符");
    }
    Integer exists = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM sys_user WHERE username = ?", Integer.class, value);
    if (exists != null && exists > 0) {
      throw new IllegalArgumentException("用户名已存在: " + value);
    }
    return value;
  }

  private String requirePassword(String password) {
    String value = password == null ? "" : password;
    if (value.trim().length() < MIN_PASSWORD_LENGTH) {
      throw new IllegalArgumentException("口令至少 " + MIN_PASSWORD_LENGTH + " 位");
    }
    return value;
  }

  private String normalizeDisplayName(String displayName, String fallback) {
    String value = displayName == null ? "" : displayName.trim();
    if (value.isBlank()) {
      value = fallback;
    }
    if (value.length() > MAX_DISPLAY_NAME_LENGTH) {
      throw new IllegalArgumentException("显示名不能超过 " + MAX_DISPLAY_NAME_LENGTH + " 个字符");
    }
    return value;
  }

  private String normalizeRole(String role) {
    String value = role == null || role.isBlank() ? "USER" : role.trim().toUpperCase();
    if (!ROLES.contains(value)) {
      throw new IllegalArgumentException("角色只能是 ADMIN 或 USER");
    }
    return value;
  }

  private String instant(Timestamp value) {
    return value == null ? null : Instant.ofEpochMilli(value.getTime()).toString();
  }

  /** 便于日志与自检：当前登录用户是否被租户约束。 */
  boolean hasActor() {
    return TenantContext.get() != null;
  }
}
