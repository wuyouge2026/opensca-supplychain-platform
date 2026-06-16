package com.opensca.api.auth;

import com.opensca.api.config.AppProperties;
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
    when(jdbcTemplate.queryForMap("SELECT id, username, password_hash, display_name, role, enabled FROM sys_user WHERE username = ?", "admin"))
        .thenReturn(Map.of(
            "id", 1L,
            "username", "admin",
            "password_hash", "$2a$10$K7CEa8xU1Q6dN1h9F6g3Y.Ry7V9x8Jx3wP0v9kQ1gQGfZ9mV6gX7K",
            "display_name", "Administrator",
            "role", "ADMIN",
            "enabled", Boolean.TRUE));
    when(passwordEncoder.matches("admin123", "$2a$10$K7CEa8xU1Q6dN1h9F6g3Y.Ry7V9x8Jx3wP0v9kQ1gQGfZ9mV6gX7K"))
        .thenReturn(true);

    AuthService service = new AuthService(jdbcTemplate, passwordEncoder, properties);

    AuthController.LoginResponse response = assertDoesNotThrow(() -> service.login("admin", "admin123"));
    assertThat(response.token()).isNotBlank();
    assertThat(response.user().get("username")).isEqualTo("admin");
  }
}
