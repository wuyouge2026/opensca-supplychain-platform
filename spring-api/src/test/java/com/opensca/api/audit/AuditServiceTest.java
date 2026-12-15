package com.opensca.api.audit;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.system.SystemSettingsService;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 审计总开关的边界。
 *
 * <p>决策：运行时开关仍可关闭普通业务审计（兼容既有配置），但认证事件
 * （登录成功/失败）与审计开关自身的变更永远写入——关审计不能再把「谁登录了」
 * 和「谁把开关关了」一起抹掉。
 */
class AuditServiceTest {

  private JdbcTemplate jdbcTemplate;
  private SystemSettingsService settingsService;
  private AuditService auditService;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    settingsService = mock(SystemSettingsService.class);
    JsonSupport json = new JsonSupport(new ObjectMapper());
    auditService = new AuditService(jdbcTemplate, json, settingsService);
  }

  @Test
  void switchOff_authSuccessAndFailureStillRecorded() {
    when(settingsService.auditLogEnabled()).thenReturn(false);

    auditService.record("admin", AuditService.ACTION_AUTH_LOGIN_SUCCESS, "sys_user", "1",
        Map.of("username", "admin", "userId", 1L));
    auditService.record("ghost", AuditService.ACTION_AUTH_LOGIN_FAILED, "sys_user", "",
        Map.of("username", "ghost"));

    verify(jdbcTemplate).update(
        anyString(),
        eq("admin"),
        eq(AuditService.ACTION_AUTH_LOGIN_SUCCESS),
        eq("sys_user"),
        eq("1"),
        anyString());
    verify(jdbcTemplate).update(
        anyString(),
        eq("ghost"),
        eq(AuditService.ACTION_AUTH_LOGIN_FAILED),
        eq("sys_user"),
        eq(""),
        anyString());
  }

  @Test
  void switchOff_ordinaryBusinessEventSkipped() {
    when(settingsService.auditLogEnabled()).thenReturn(false);

    auditService.record("alice", "CREATE_PROJECT", "project", "9", Map.of("name", "demo"));

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void switchOff_auditSwitchChangeStillRecorded() {
    when(settingsService.auditLogEnabled()).thenReturn(false);

    auditService.record("admin", AuditService.ACTION_UPDATE_SYSTEM_CONFIG,
        "system_config", "-", Map.of("audit_log_enabled", false));

    verify(jdbcTemplate, times(1)).update(
        anyString(),
        eq("admin"),
        eq(AuditService.ACTION_UPDATE_SYSTEM_CONFIG),
        eq("system_config"),
        eq("-"),
        anyString());
  }

  @Test
  void switchOn_ordinaryBusinessEventRecorded() {
    when(settingsService.auditLogEnabled()).thenReturn(true);

    auditService.record("alice", "CREATE_PROJECT", "project", "9", Map.of("name", "demo"));

    verify(jdbcTemplate, times(1)).update(
        anyString(),
        eq("alice"),
        eq("CREATE_PROJECT"),
        eq("project"),
        eq("9"),
        anyString());
  }
}
