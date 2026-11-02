package com.opensca.api.auth;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.common.InvalidCredentialsException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.system.SystemSettingsService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.SecretKey;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {
  private final JdbcTemplate jdbcTemplate;
  private final PasswordEncoder passwordEncoder;
  private final AppProperties properties;
  private final SystemSettingsService settingsService;
  private final AuditService auditService;
  private final SecretKey signingKey;

  public AuthService(
      JdbcTemplate jdbcTemplate,
      PasswordEncoder passwordEncoder,
      AppProperties properties,
      SystemSettingsService settingsService,
      AuditService auditService) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
    this.properties = properties;
    this.settingsService = settingsService;
    this.auditService = auditService;
    String secret = properties.getAuth().getJwtSecret();
    if (secret == null || secret.isBlank() || secret.getBytes().length < 32) {
      // 安全要求：JWT 签名密钥必须由部署方注入（OPENSCA_JWT_SECRET）且不小于 32 字节；
      // 不得退化为固定补齐串或默认值，否则任何人都能离线伪造 ADMIN token。
      throw new IllegalStateException(
          "未配置合法的 opensca.auth.jwt-secret（OPENSCA_JWT_SECRET，至少 32 字节），拒绝启动");
    }
    this.signingKey = Keys.hmacShaKeyFor(secret.getBytes());
  }

  public AuthController.LoginResponse login(String username, String password) {
    Map<String, Object> user;
    try {
      user = jdbcTemplate.queryForMap(
          "SELECT id, username, password_hash, display_name, role, enabled, tenant_id,"
              + " must_change_password FROM sys_user WHERE username = ?",
          username);
    } catch (EmptyResultDataAccessException ex) {
      throw new InvalidCredentialsException("用户名或密码错误");
    }
    if (!isEnabled(user.get("enabled"))) {
      throw new ForbiddenException("用户已停用");
    }
    String hash = String.valueOf(user.get("password_hash"));
    if (!passwordEncoder.matches(password, hash)) {
      throw new InvalidCredentialsException("用户名或密码错误");
    }

    long userId = ((Number) user.get("id")).longValue();
    String displayName = String.valueOf(user.get("display_name"));
    String role = String.valueOf(user.get("role"));
    Object tenantValue = user.get("tenant_id");
    Long tenantId = tenantValue instanceof Number number ? number.longValue() : null;
    // Token 有效期取自系统配置（未配置时回落环境变量），使「系统设置」里的修改真正生效
    long expiresAt = Instant.now().plusSeconds(settingsService.tokenHours() * 3600L).getEpochSecond();

    String token = issueSession(userId, username, displayName, role, tenantId, expiresAt);

    // Map.of 不接受 null 值，因此用 HashMap 承载可空的 tenantId
    Map<String, Object> userMap = new HashMap<>();
    userMap.put("id", userId);
    userMap.put("username", username);
    userMap.put("displayName", displayName);
    userMap.put("role", role);
    userMap.put("expiresAt", expiresAt);
    userMap.put("tenantId", tenantId);
    // A-09：引导期创建的账号首登必须改密（供应者知道初始口令，首登后立即失效）
    userMap.put("mustChangePassword", isEnabled(user.get("must_change_password")));

    return new AuthController.LoginResponse(token, "Bearer", expiresAt, userMap);
  }

  /**
   * A-09：修改自身口令（首登强制改密的落地端点）。
   *
   * <p>校验链：会话有效 → 当前口令正确 → 新口令满足策略（≥10 位且与旧口令不同）→
   * 更新哈希并清除 must_change_password 标记 → 审计留痕。
   *
   * @return 更新后的用户信息（mustChangePassword 恒为 false）
   */
  public Map<String, Object> changePassword(String authorization, String currentPassword,
      String newPassword) {
    SessionUser session = requireSession(authorization);
    if (currentPassword == null || currentPassword.isBlank()
        || newPassword == null || newPassword.isBlank()) {
      throw new IllegalArgumentException("当前口令与新口令均不能为空");
    }
    if (newPassword.length() < 10) {
      throw new IllegalArgumentException("新口令长度至少 10 位");
    }
    Map<String, Object> user;
    try {
      user = jdbcTemplate.queryForMap(
          "SELECT password_hash, must_change_password FROM sys_user WHERE id = ?",
          session.id());
    } catch (EmptyResultDataAccessException ex) {
      throw new ForbiddenException("用户不存在或已停用");
    }
    String hash = String.valueOf(user.get("password_hash"));
    if (!passwordEncoder.matches(currentPassword, hash)) {
      throw new InvalidCredentialsException("当前口令不正确");
    }
    if (passwordEncoder.matches(newPassword, hash)) {
      throw new IllegalArgumentException("新口令不能与当前口令相同");
    }
    jdbcTemplate.update(
        "UPDATE sys_user SET password_hash = ?, must_change_password = 0 WHERE id = ?",
        passwordEncoder.encode(newPassword), session.id());
    auditService.record(session.username(), "AUTH_PASSWORD_CHANGE", "sys_user",
        String.valueOf(session.id()), Map.of("mustChangePasswordCleared", true));

    long expiresAt = Instant.now().plusSeconds(settingsService.tokenHours() * 3600L).getEpochSecond();
    String token = issueSession(session.id(), session.username(), session.displayName(),
        session.role(), session.tenantId(), expiresAt);
    Map<String, Object> result = new HashMap<>();
    result.put("token", token);
    result.put("tokenType", "Bearer");
    result.put("expiresAt", expiresAt);
    result.put("user", Map.of(
        "id", session.id(),
        "username", session.username(),
        "displayName", session.displayName(),
        "role", session.role(),
        "expiresAt", expiresAt,
        "tenantId", session.tenantId(),
        "mustChangePassword", false));
    return result;
  }

  /**
   * 统一签发会话令牌（G-19：OIDC 登录与口令登录共用同一套 claims 与签名口径）。
   *
   * @param expiresAt 秒级 Unix 时间戳
   */
  public String issueSession(long userId, String username, String displayName, String role,
      Long tenantId, long expiresAt) {
    var tokenBuilder = Jwts.builder()
        .subject(String.valueOf(userId))
        .claim("username", username)
        .claim("displayName", displayName)
        .claim("role", role)
        .issuedAt(new Date())
        .expiration(new Date(expiresAt * 1000L));
    if (tenantId != null) {
      tokenBuilder.claim("tenantId", tenantId);
    }
    return tokenBuilder.signWith(signingKey).compact();
  }

  private boolean isEnabled(Object value) {
    if (value instanceof Boolean bool) return bool;
    if (value instanceof Number number) return number.intValue() == 1;
    if (value == null) return false;
    String text = String.valueOf(value).trim();
    return "1".equals(text) || "true".equalsIgnoreCase(text);
  }

  public Map<String, Object> currentUser(String authorization) {
    SessionUser user = requireSession(authorization);
    return user.toMap();
  }

  public SessionUser requireSession(String authorization) {
    String token = extractToken(authorization);
    return parseToken(token);
  }

  private String extractToken(String authorization) {
    if (authorization == null || authorization.isBlank()) {
      throw new InvalidCredentialsException("缺少 Authorization");
    }
    if (authorization.startsWith("Bearer ")) {
      return authorization.substring("Bearer ".length()).trim();
    }
    return authorization.trim();
  }

  private SessionUser parseToken(String token) {
    try {
      Claims claims = Jwts.parser()
          .verifyWith(signingKey)
          .build()
          .parseSignedClaims(token)
          .getPayload();
      Object tenantClaim = claims.get("tenantId");
      Long tenantId = tenantClaim instanceof Number number ? number.longValue() : null;
      return new SessionUser(
          Long.parseLong(claims.getSubject()),
          claims.get("username", String.class),
          claims.get("displayName", String.class),
          claims.get("role", String.class),
          claims.getExpiration().getTime() / 1000L,
          tenantId);
    } catch (JwtException | NumberFormatException ex) {
      throw new InvalidCredentialsException("登录态无效或已过期");
    }
  }

  public record SessionUser(
      long id, String username, String displayName, String role, long expiresAt, Long tenantId) {
    public Map<String, Object> toMap() {
      // HashMap：tenantId 可能为 null（Map.of 不允许 null 值）
      Map<String, Object> values = new HashMap<>();
      values.put("id", id);
      values.put("username", username);
      values.put("displayName", displayName);
      values.put("role", role);
      values.put("expiresAt", expiresAt);
      values.put("tenantId", tenantId);
      return values;
    }
  }
}