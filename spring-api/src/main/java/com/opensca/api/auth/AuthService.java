package com.opensca.api.auth;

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
  private final LoginThrottle loginThrottle;
  private final SecretKey signingKey;

  public AuthService(
      JdbcTemplate jdbcTemplate,
      PasswordEncoder passwordEncoder,
      AppProperties properties,
      SystemSettingsService settingsService,
      LoginThrottle loginThrottle) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
    this.properties = properties;
    this.settingsService = settingsService;
    this.loginThrottle = loginThrottle;
    String secret = properties.getAuth().getJwtSecret();
    if (secret == null || secret.isBlank() || secret.getBytes().length < 32) {
      // 安全要求：JWT 签名密钥必须由部署方注入（OPENSCA_JWT_SECRET）且不小于 32 字节；
      // 不得退化为固定补齐串或默认值，否则任何人都能离线伪造 ADMIN token。
      throw new IllegalStateException(
          "未配置合法的 opensca.auth.jwt-secret（OPENSCA_JWT_SECRET，至少 32 字节），拒绝启动");
    }
    this.signingKey = Keys.hmacShaKeyFor(secret.getBytes());
  }

  /** 兼容旧签名（不带上来源 IP 的调用方，例如单元测试）。 */
  public AuthController.LoginResponse login(String username, String password) {
    return login(username, password, null);
  }

  public AuthController.LoginResponse login(String username, String password, String clientIp) {
    // 先做节流校验：已锁定或时间窗内失败过多直接 429，避免继续对密码哈希做计算
    String throttleKey = username == null ? "" : username.trim().toLowerCase();
    loginThrottle.assertAllowed(throttleKey, clientIp);

    Map<String, Object> user;
    try {
      user = jdbcTemplate.queryForMap(
          "SELECT id, username, password_hash, display_name, role, enabled, tenant_id FROM sys_user WHERE username = ?",
          username);
    } catch (EmptyResultDataAccessException ex) {
      loginThrottle.recordFailure(throttleKey, clientIp);
      throw new InvalidCredentialsException("用户名或密码错误");
    }
    if (!isEnabled(user.get("enabled"))) {
      throw new ForbiddenException("用户已停用");
    }
    String hash = String.valueOf(user.get("password_hash"));
    if (!passwordEncoder.matches(password, hash)) {
      loginThrottle.recordFailure(throttleKey, clientIp);
      throw new InvalidCredentialsException("用户名或密码错误");
    }
    loginThrottle.recordSuccess(throttleKey);

    long userId = ((Number) user.get("id")).longValue();
    String displayName = String.valueOf(user.get("display_name"));
    String role = String.valueOf(user.get("role"));
    Object tenantValue = user.get("tenant_id");
    Long tenantId = tenantValue instanceof Number number ? number.longValue() : null;
    // Token 有效期取自系统配置（未配置时回落环境变量），使「系统设置」里的修改真正生效
    long expiresAt = Instant.now().plusSeconds(settingsService.tokenHours() * 3600L).getEpochSecond();

    // Build JWT with user claims（含租户：服务层据此做资源归属判定）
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
    String token = tokenBuilder.signWith(signingKey).compact();

    // Map.of 不接受 null 值，因此用 HashMap 承载可空的 tenantId
    Map<String, Object> userMap = new HashMap<>();
    userMap.put("id", userId);
    userMap.put("username", username);
    userMap.put("displayName", displayName);
    userMap.put("role", role);
    userMap.put("expiresAt", expiresAt);
    userMap.put("tenantId", tenantId);

    return new AuthController.LoginResponse(token, "Bearer", expiresAt, userMap);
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