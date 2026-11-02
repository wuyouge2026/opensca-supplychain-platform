package com.opensca.api.auth;

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.system.SystemSettingsService;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthServiceTest {
  @Test
  void loginShouldAcceptBooleanEnabledFlag() {
    JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
    PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
    AppProperties properties = new AppProperties();
    // AuthService 现在对缺失/过短的 JWT 密钥 fail-fast，单测必须提供合法密钥
    properties.getAuth().setJwtSecret("unit-test-secret-0123456789abcdefghijklmn");
    when(jdbcTemplate.queryForMap(
            "SELECT id, username, password_hash, display_name, role, enabled, tenant_id,"
                + " must_change_password FROM sys_user WHERE username = ?",
            "admin"))
        .thenReturn(Map.of(
            "id", 1L,
            "username", "admin",
            "password_hash", "$2a$10$K7CEa8xU1Q6dN1h9F6g3Y.Ry7V9x8Jx3wP0v9kQ1gQGfZ9mV6gX7K",
            "display_name", "Administrator",
            "role", "ADMIN",
            "tenant_id", 7L,
            "enabled", Boolean.TRUE));
    when(passwordEncoder.matches("admin123", "$2a$10$K7CEa8xU1Q6dN1h9F6g3Y.Ry7V9x8Jx3wP0v9kQ1gQGfZ9mV6gX7K"))
        .thenReturn(true);

    // Token 有效期现在取自系统配置（SystemSettingsService），单测里用真实实现 + mock 的 JdbcTemplate：
    // 读不到配置会回落 properties，符合“配置读不到不影响登录”的预期
    SystemSettingsService settingsService = new SystemSettingsService(jdbcTemplate, properties);
    AuthService service = new AuthService(
        jdbcTemplate, passwordEncoder, properties, settingsService, mock(AuditService.class));

    AuthController.LoginResponse response = assertDoesNotThrow(() -> service.login("admin", "admin123"));
    assertThat(response.token()).isNotBlank();
    assertThat(response.user().get("username")).isEqualTo("admin");
    // 租户随令牌下发：服务层据此做资源归属判定
    assertThat(response.user().get("tenantId")).isEqualTo(7L);
  }
}