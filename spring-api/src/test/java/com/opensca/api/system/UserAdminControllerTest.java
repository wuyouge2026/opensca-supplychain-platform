package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * 用户管理的审计留痕（P5）：创建/更新必须能还原"改了哪些角色"。
 *
 * <p>纯 Mockito：只锁控制器如何组装 audit detail，不启动 Spring 上下文。审计是事后追责的唯一证据，
 * 只记主角色 {@code role} 的话，"给某人加了 ADMIN"与"把某人从 ADMIN+USER 改成 ADMIN"看起来一样，
 * 特权变更无法重建。
 */
class UserAdminControllerTest {

  private UserAdminService userAdminService;
  private AuditService auditService;
  private UserAdminController controller;

  @BeforeEach
  void setUp() {
    userAdminService = mock(UserAdminService.class);
    auditService = mock(AuditService.class);
    controller = new UserAdminController(userAdminService, auditService);
  }

  @Test
  void create_审计包含角色前后值() {
    Map<String, Object> created = new LinkedHashMap<>();
    created.put("id", 9L);
    created.put("username", "newbie");
    created.put("role", "ADMIN");
    created.put("roles", List.of("ADMIN", "USER"));
    when(userAdminService.create(
        any(), any(), any(), any(), any(), any(), any())).thenReturn(created);

    controller.create(new UserAdminController.CreateUserRequest(
        "newbie", "password123", "新用户", null, List.of("ADMIN", "USER"), true));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        isNull(), eq("CREATE_USER"), eq("sys_user"), eq("9"), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("rolesBefore", List.of())
        .containsEntry("rolesAfter", List.of("ADMIN", "USER"))
        .containsEntry("role", "ADMIN");
  }

  @Test
  void update_审计包含角色前后值() {
    Map<String, Object> updated = new LinkedHashMap<>();
    updated.put("id", 2L);
    updated.put("role", "ADMIN");
    updated.put("roles", List.of("ADMIN", "USER"));
    updated.put("enabled", true);
    when(userAdminService.rolesOf(2L)).thenReturn(List.of("USER"));
    when(userAdminService.update(
        eq(2L), any(), any(), any(), any(), any(), any(), any())).thenReturn(updated);

    controller.update(2L, new UserAdminController.UpdateUserRequest(
        null, null, List.of("ADMIN", "USER"), null, null));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(
        isNull(), eq("UPDATE_USER"), eq("sys_user"), eq("2"), detail.capture());
    assertThat(detail.getValue())
        .containsEntry("rolesBefore", List.of("USER"))
        .containsEntry("rolesAfter", List.of("ADMIN", "USER"))
        .containsEntry("role", "ADMIN")
        .containsEntry("enabled", true)
        .containsEntry("passwordReset", false);
  }
}
