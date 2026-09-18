package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.config.AppProperties;
import com.opensca.api.security.TenantContext;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * 系统设置与用户管理的安全边界测试。
 *
 * <p>这两块是"能改全局行为、能改账号"的管理面，重点锁三类约束：
 * 取值白名单（不能写任意配置）、不能让自己失去管理员身份（防止锁死系统）、
 * 口令必须哈希且不回显。
 */
class SystemSettingsServiceTest {

  private JdbcTemplate jdbcTemplate;
  private AppProperties properties;
  private SystemSettingsService service;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    properties = new AppProperties();
    properties.getAuth().setTokenHours(24);
    service = new SystemSettingsService(jdbcTemplate, properties);
    // 管理面接口都要求管理员；模拟已登录的 ADMIN
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 7L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void tokenHours_未配置时回落环境变量默认值() {
    // mock 的 JdbcTemplate 不返回任何行 → 视为未配置
    assertThat(service.tokenHours()).isEqualTo(24);
  }

  @Test
  void auditLogEnabled_未配置时默认开启() {
    assertThat(service.auditLogEnabled()).isTrue();
  }

  @Test
  void update_tokenHours越界_拒绝且不写库() {
    assertThatThrownBy(() -> service.update(Map.of(SystemSettingsService.TOKEN_HOURS, 0)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("Token 有效期");

    assertThatThrownBy(() -> service.update(Map.of(SystemSettingsService.TOKEN_HOURS, 9999)))
        .isInstanceOf(IllegalArgumentException.class);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void update_非白名单键_拒绝() {
    assertThatThrownBy(() -> service.update(Map.of("jwt_secret", "hack")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("没有可更新的系统配置项");

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void update_合法值_写入并回读() {
    Map<String, Object> updated = service.update(Map.of(
        SystemSettingsService.TOKEN_HOURS, 48,
        SystemSettingsService.AUDIT_LOG_ENABLED, false));

    verify(jdbcTemplate).update(anyString(), eq(SystemSettingsService.TOKEN_HOURS), eq("48"));
    verify(jdbcTemplate).update(anyString(), eq(SystemSettingsService.AUDIT_LOG_ENABLED), eq("false"));
    // 回读视图里至少包含两个键（配置值来自回读，这里只校验形状稳定）
    assertThat(updated).containsKeys(
        SystemSettingsService.TOKEN_HOURS,
        SystemSettingsService.AUDIT_LOG_ENABLED,
        "jwtSecretConfigured");
  }

  @Test
  void read_非管理员_拒绝() {
    TenantContext.set(new AuthService.SessionUser(2L, "user", "普通用户", "USER", 0L, 7L));

    assertThatThrownBy(() -> service.read())
        .hasMessageContaining("需要管理员权限");
  }
}