package com.opensca.api.auth;

import com.opensca.api.config.AppProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.time.Instant;
import java.util.Date;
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
  private final SecretKey signingKey;

  public AuthService(JdbcTemplate jdbcTemplate, PasswordEncoder passwordEncoder, AppProperties properties) {
    this.jdbcTemplate = jdbcTemplate;
    this.passwordEncoder = passwordEncoder;
    this.properties = properties;
    String secret = properties.getAuth().getJwtSecret();
    if (secret == null || secret.length() < 32) {
      // Pad to 32 bytes minimum for HMAC-SHA256
      secret = (secret == null ? "" : secret) + "change_this_to_a_long_secret!";
    }
    this.signingKey = Keys.hmacShaKeyFor(secret.getBytes());
  }

  public AuthController.LoginResponse login(String username, String password) {
    Map<String, Object> user;
    try {
      user = jdbcTemplate.queryForMap(
          "SELECT id, username, password_hash, display_name, role, enabled FROM sys_user WHERE username = ?",
          username);
    } catch (EmptyResultDataAccessException ex) {
      throw new IllegalArgumentException("用户名或密码错误");
    }
    if (!isEnabled(user.get("enabled"))) {
      throw new IllegalArgumentException("用户已停用");
    }
    String hash = String.valueOf(user.get("password_hash"));
    if (!passwordEncoder.matches(password, hash)) {
      throw new IllegalArgumentException("用户名或密码错误");
    }

    long userId = ((Number) user.get("id")).longValue();
    String displayName = String.valueOf(user.get("display_name"));
    String role = String.valueOf(user.get("role"));
    long expiresAt = Instant.now().plusSeconds(properties.getAuth().getTokenHours() * 3600L).getEpochSecond();

    // Build JWT with user claims
    String token = Jwts.builder()
        .subject(String.valueOf(userId))
        .claim("username", username)
        .claim("displayName", displayName)
        .claim("role", role)
        .issuedAt(new Date())
        .expiration(new Date(expiresAt * 1000L))
        .signWith(signingKey)
        .compact();

    Map<String, Object> userMap = Map.of(
        "id", userId,
        "username", username,
        "displayName", displayName,
        "role", role,
        "expiresAt", expiresAt);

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
      throw new IllegalArgumentException("缺少 Authorization");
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
      return new SessionUser(
          Long.parseLong(claims.getSubject()),
          claims.get("username", String.class),
          claims.get("displayName", String.class),
          claims.get("role", String.class),
          claims.getExpiration().getTime() / 1000L);
    } catch (JwtException | NumberFormatException ex) {
      throw new IllegalArgumentException("登录态无效或已过期");
    }
  }

  public record SessionUser(long id, String username, String displayName, String role, long expiresAt) {
    public Map<String, Object> toMap() {
      return Map.of(
          "id", id,
          "username", username,
          "displayName", displayName,
          "role", role,
          "expiresAt", expiresAt);
    }
  }
}
