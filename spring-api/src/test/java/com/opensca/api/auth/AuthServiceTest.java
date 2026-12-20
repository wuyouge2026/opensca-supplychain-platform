package com.opensca.api.auth;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.InvalidCredentialsException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.permission.RoleService;
import com.opensca.api.system.SystemSettingsService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthServiceTest {

  private static final String SECRET = "unit-test-secret-0123456789abcdefghijklmn";
  private static final String HASH = "$2a$10$K7CEa8xU1Q6dN1h9F6g3Y.Ry7V9x8Jx3wP0v9kQ1gQGfZ9mV6gX7K";

  private JdbcTemplate jdbcTemplate;
  private PasswordEncoder passwordEncoder;
  private AppProperties properties;
  private RoleService roleService;
  private AuditService auditService;
  private AuthService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    passwordEncoder = mock(PasswordEncoder.class);
    roleService = mock(RoleService.class);
    auditService = mock(AuditService.class);
    properties = new AppProperties();
    // AuthService 对缺失/过短的 JWT 密钥 fail-fast，单测必须提供合法密钥
    properties.getAuth().setJwtSecret(SECRET);
    when(jdbcTemplate.queryForMap(
            "SELECT id, username, password_hash, display_name, role, enabled, tenant_id, must_change_password FROM sys_user WHERE username = ?",
            "admin"))
        .thenReturn(Map.of(
            "id", 1L,
            "username", "admin",
            "password_hash", HASH,
            "display_name", "Administrator",
            "role", "ADMIN",
            "tenant_id", 7L,
            "enabled", Boolean.TRUE,
            "must_change_password", 0));
    // 每个请求的会话重查（parseToken）：以数据库当前账号状态/角色为准
    when(jdbcTemplate.queryForMap(
            "SELECT enabled, role, tenant_id, must_change_password FROM sys_user WHERE id = ?",
            1L))
        .thenReturn(Map.of(
            "enabled", Boolean.TRUE,
            "role", "ADMIN",
            "tenant_id", 7L,
            "must_change_password", 0));
    when(passwordEncoder.matches("admin123", HASH)).thenReturn(true);
    // 登录时角色集合来自关联表（sys_user_role + sys_role），不再读 sys_user.role
    when(roleService.rolesOf(1L)).thenReturn(Set.of("ADMIN"));

    // Token 有效期现在取自系统配置（SystemSettingsService），单测里用真实实现 + mock 的 JdbcTemplate：
    // 读不到配置会回落 properties，符合“配置读不到不影响登录”的预期
    SystemSettingsService settingsService = new SystemSettingsService(jdbcTemplate, properties);
    service = new AuthService(jdbcTemplate, passwordEncoder, properties, settingsService,
        new LoginThrottle(LoginThrottleTest.mockRedis()), roleService, auditService);
  }

  @Test
  void loginShouldAcceptBooleanEnabledFlag() {
    AuthController.LoginResponse response = assertDoesNotThrow(() -> service.login("admin", "admin123"));
    assertThat(response.token()).isNotBlank();
    assertThat(response.user().get("username")).isEqualTo("admin");
    // 租户随令牌下发：服务层据此做资源归属判定
    assertThat(response.user().get("tenantId")).isEqualTo(7L);
  }

  @Test
  @SuppressWarnings("unchecked")
  void loginSuccess_auditsUsernameAndUserIdWithoutSecrets() {
    service.login("admin", "admin123");

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("admin"),
        eq(AuditService.ACTION_AUTH_LOGIN_SUCCESS),
        eq("sys_user"),
        eq("1"),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("username", "admin")
        .containsEntry("userId", 1L)
        .doesNotContainKeys("password", "token");
    assertThat(detail.getValue().toString())
        .doesNotContain("admin123")
        .doesNotContain("Bearer");
  }

  @Test
  @SuppressWarnings("unchecked")
  void wrongPassword_auditsFailureWithoutLeakingPasswordOrToken() {
    when(passwordEncoder.matches("wrong-pass", HASH)).thenReturn(false);

    assertThatThrownBy(() -> service.login("admin", "wrong-pass"))
        .isInstanceOf(InvalidCredentialsException.class)
        .hasMessage("用户名或密码错误");

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("admin"),
        eq(AuditService.ACTION_AUTH_LOGIN_FAILED),
        eq("sys_user"),
        eq("1"),
        detail.capture());
    assertThat(detail.getValue())
        .containsEntry("username", "admin")
        .containsEntry("userId", 1L)
        .doesNotContainKeys("password", "token");
    assertThat(detail.getValue().toString())
        .doesNotContain("wrong-pass")
        .doesNotContain("admin123")
        .doesNotContain("Bearer");
  }

  @Test
  @SuppressWarnings("unchecked")
  void unknownUser_auditsAttemptedUsernameOnly() {
    when(jdbcTemplate.queryForMap(
            "SELECT id, username, password_hash, display_name, role, enabled, tenant_id, must_change_password FROM sys_user WHERE username = ?",
            "ghost"))
        .thenThrow(new EmptyResultDataAccessException(1));

    assertThatThrownBy(() -> service.login("ghost", "whatever"))
        .isInstanceOf(InvalidCredentialsException.class)
        .hasMessage("用户名或密码错误");

    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        eq("ghost"),
        eq(AuditService.ACTION_AUTH_LOGIN_FAILED),
        eq("sys_user"),
        eq(""),
        detail.capture());
    // 未知账号不写 userId，也不写密码/令牌：审计里只能看到尝试的用户名
    assertThat(detail.getValue()).containsExactly(Map.entry("username", "ghost"));
  }

  @Test
  void auditFailure_doesNotBreakSuccessfulLogin() {
    doThrow(new RuntimeException("audit db down"))
        .when(auditService).record(any(), anyString(), anyString(), anyString(), any());

    AuthController.LoginResponse response =
        assertDoesNotThrow(() -> service.login("admin", "admin123"));

    assertThat(response.token()).isNotBlank();
    assertThat(response.user().get("username")).isEqualTo("admin");
  }

  @Test
  void 登录角色集合取自关联表并同时下发roles声明() {
    when(roleService.rolesOf(1L)).thenReturn(new java.util.LinkedHashSet<>(List.of("USER", "ADMIN")));

    AuthController.LoginResponse response = service.login("admin", "admin123");

    assertThat(response.user().get("roles")).isEqualTo(Set.of("USER", "ADMIN"));
    // 旧前端只认 role：主角色按 R20 派生为 ADMIN
    assertThat(response.user().get("role")).isEqualTo("ADMIN");

    AuthService.SessionUser session = service.requireSession("Bearer " + response.token());
    assertThat(session.roles()).containsExactlyInAnyOrder("USER", "ADMIN");
    assertThat(session.role()).isEqualTo("ADMIN");
  }

  @Test
  void 令牌声明不再被信任_以数据库当前角色为准() {
    // 安全修复：JWT 只做身份来源，每次请求以 sys_user_role 当前授权为准；
    // 即使旧令牌里写着 USER+ADMIN，数据库已降权为 USER 时也只能得到 USER。
    when(roleService.rolesOf(1L)).thenReturn(Set.of("USER"));
    String token = token(builder -> builder
        .claim("role", "USER")
        .claim("roles", List.of("USER", "ADMIN")));

    AuthService.SessionUser session = service.requireSession(token);

    assertThat(session.roles()).containsExactly("USER");
    assertThat(session.role()).isEqualTo("USER");
  }

  @Test
  void 停用用户的旧令牌立即失效() {
    when(jdbcTemplate.queryForMap(
            "SELECT enabled, role, tenant_id, must_change_password FROM sys_user WHERE id = ?",
            1L))
        .thenReturn(Map.of(
            "enabled", Boolean.FALSE,
            "role", "ADMIN",
            "tenant_id", 7L,
            "must_change_password", 0));

    assertThatThrownBy(() -> service.requireSession(token(builder -> builder.claim("role", "ADMIN"))))
        .isInstanceOf(InvalidCredentialsException.class);
  }

  @Test
  void 修改口令校验当前口令并清除首登改密标记() {
    when(passwordEncoder.matches("admin123", HASH)).thenReturn(true);
    when(passwordEncoder.encode("NewPassw0rd!")).thenReturn("NEW_HASH");
    when(jdbcTemplate.queryForMap(
            "SELECT username, password_hash, display_name, role, enabled, tenant_id FROM sys_user WHERE id = ?",
            1L))
        .thenReturn(Map.of(
            "username", "admin",
            "password_hash", HASH,
            "display_name", "Administrator",
            "role", "ADMIN",
            "enabled", Boolean.TRUE,
            "tenant_id", 7L));

    AuthController.LoginResponse response =
        service.changePassword(token(builder -> builder.claim("role", "ADMIN")), "admin123", "NewPassw0rd!");

    verify(jdbcTemplate).update(
        "UPDATE sys_user SET password_hash = ?, must_change_password = 0 WHERE id = ?",
        "NEW_HASH", 1L);
    assertThat(response.token()).isNotBlank();
    assertThat(response.user().get("mustChangePassword")).isEqualTo(false);
  }

  @Test
  void 旧令牌只有role声明时回退为单元素集合() {
    // 硬性约束：线上存量 JWT 里没有 roles 声明，必须继续可用（不能被强制重登）
    AuthService.SessionUser session = service.requireSession(token(builder -> builder.claim("role", "ADMIN")));

    assertThat(session.roles()).containsExactly("ADMIN");
    assertThat(session.role()).isEqualTo("ADMIN");
    assertThat(session.username()).isEqualTo("admin");
  }

  @Test
  void 关联表为空时回退到sys_user_role的旧值() {
    // R20 迁移期兜底：关联表没有行（例如用户刚由管理界面创建、尚未同步）时沿用 sys_user.role，
    // 否则这类用户登录后角色集合为空，每个动作都 403。
    when(roleService.rolesOf(1L)).thenReturn(Set.of());

    AuthController.LoginResponse response = service.login("admin", "admin123");

    assertThat(response.user().get("roles")).isEqualTo(Set.of("ADMIN"));
    assertThat(service.requireSession(response.token()).role()).isEqualTo("ADMIN");
  }

  @Test
  void 数据库角色也为空时角色集合为空() {
    when(roleService.rolesOf(1L)).thenReturn(Set.of());
    when(jdbcTemplate.queryForMap(
            "SELECT enabled, role, tenant_id, must_change_password FROM sys_user WHERE id = ?",
            1L))
        .thenReturn(Map.of(
            "enabled", Boolean.TRUE,
            "role", "",
            "tenant_id", 7L,
            "must_change_password", 0));

    AuthService.SessionUser session = service.requireSession(token(builder -> {}));

    assertThat(session.roles()).isEmpty();
    assertThat(session.role()).isNull();
  }

  @Test
  void 无效令牌仍然拒绝() {
    assertThatThrownBy(() -> service.requireSession("not-a-jwt"))
        .isInstanceOf(RuntimeException.class);
  }

  /** 用与 AuthService 相同的密钥手搓令牌：roles 声明是可选的新增，旧令牌没有它。 */
  private String token(java.util.function.Consumer<io.jsonwebtoken.JwtBuilder> customizer) {
    SecretKey key = Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8));
    var builder = Jwts.builder()
        .subject("1")
        .claim("username", "admin")
        .claim("displayName", "Administrator")
        .claim("tenantId", 7L)
        .issuedAt(new Date())
        .expiration(Date.from(Instant.now().plusSeconds(3600)));
    customizer.accept(builder);
    return builder.signWith(key).compact();
  }
}
