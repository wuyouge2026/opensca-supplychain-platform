package com.opensca.api.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.opensca.api.permission.PermissionService;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * {@code GET /api/auth/me} 新增 {@code permissions} 字段的口径测试。
 *
 * <p>这是全站唯一把"当前用户能做什么"交给前端的地方（Task 7 的按钮显隐据它判定），所以两件事
 * 必须钉死：
 * <ul>
 *   <li>非管理员取 {@link PermissionService#grantedTo}——与拦截器判权同源，界面显示什么就真能做什么；
 *   <li>管理员展开 catalog 时按 {@code enabled = 1} 过滤（R8）——catalog 故意含停用项，
 *       直接展开会广告出"点了就 403"的权限。
 * </ul>
 *
 * <p>纯 JUnit + Mockito：不起 Spring 上下文（本仓库没有这类基建），只测控制器如何组装响应。
 */
class AuthControllerTest {

  private AuthService authService;
  private PermissionService permissionService;
  private AuthController controller;

  @BeforeEach
  void setUp() {
    authService = mock(AuthService.class);
    permissionService = mock(PermissionService.class);
    controller = new AuthController(authService, permissionService);
  }

  @Test
  void 普通用户的权限取其启用中的授权() {
    when(authService.currentUser("Bearer t")).thenReturn(session("USER"));
    when(permissionService.grantedTo("USER"))
        .thenReturn(new LinkedHashSet<>(List.of("scan:create", "finding:review")));
    // 反向桩：若实现错误地按 catalog 展开，断言会看到 project:edit 而失败
    when(permissionService.catalog()).thenReturn(List.of(permission("project:edit", true)));

    Map<String, Object> me = controller.me("Bearer t");

    assertThat(me.get("permissions")).isEqualTo(List.of("scan:create", "finding:review"));
    assertThat(me)
        .as("只新增 permissions，其它字段保持原样")
        .containsEntry("id", 7L)
        .containsEntry("username", "alice")
        .containsEntry("displayName", "爱丽丝")
        .containsEntry("role", "USER")
        .containsEntry("expiresAt", 123L)
        .containsEntry("tenantId", 1L);
  }

  @Test
  void 管理员展开全部启用权限且不含停用项() {
    when(authService.currentUser(any())).thenReturn(session("ADMIN"));
    // "管理员恒有全部"不依赖授权表：即使该角色的授权被清空，仍应展开全部启用权限
    when(permissionService.grantedTo(any())).thenReturn(Set.of());
    when(permissionService.catalog())
        .thenReturn(
            List.of(
                permission("finding:review", true),
                permission("scan:cancel", false),
                permission("asset:edit", true)));

    Map<String, Object> me = controller.me("Bearer t");

    assertThat(me.get("permissions"))
        .as("R8：停用权限不得出现在 /me 里，否则界面会显示一个点了必然 403 的按钮")
        .isEqualTo(List.of("finding:review", "asset:edit"));
  }

  @Test
  void 角色缺失时权限为空且不影响其它字段() {
    when(authService.currentUser(any())).thenReturn(session(null));
    when(permissionService.grantedTo(isNull())).thenReturn(Set.of());

    Map<String, Object> me = controller.me(null);

    assertThat(me.get("permissions")).isEqualTo(List.of());
    assertThat(me.get("role")).isNull();
    assertThat(me).containsEntry("username", "alice");
  }

  private static Map<String, Object> session(String role) {
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("id", 7L);
    user.put("username", "alice");
    user.put("displayName", "爱丽丝");
    user.put("role", role);
    user.put("expiresAt", 123L);
    user.put("tenantId", 1L);
    return user;
  }

  private static Map<String, Object> permission(String code, boolean enabled) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("code", code);
    row.put("name", code);
    row.put("module", code.substring(0, code.indexOf(':')));
    row.put("description", "");
    row.put("enabled", enabled);
    return row;
  }
}
