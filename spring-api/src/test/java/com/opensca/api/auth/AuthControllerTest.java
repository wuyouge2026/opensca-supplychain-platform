package com.opensca.api.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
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
 * {@code GET /api/auth/me} 的响应口径测试。
 *
 * <p>这是全站唯一把"当前用户能做什么"交给前端的地方（Task 7 的按钮显隐据它判定），所以三件事
 * 必须钉死：
 * <ul>
 *   <li>非管理员取 {@link PermissionService#grantedTo(Set)}（多角色并集）——与拦截器判权同源，
 *       界面显示什么就真能做什么；
 *   <li>管理员展开 catalog 时按 {@code enabled = 1} 过滤（R8）——catalog 故意含停用项，
 *       直接展开会广告出"点了就 403"的权限；
 *   <li>{@code role}（主角色）与 {@code roles}（角色数组）同时下发：旧前端只读 role，
 *       新前端读 roles，后端两个都给。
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
    when(permissionService.grantedTo(Set.of("USER")))
        .thenReturn(new LinkedHashSet<>(List.of("scan:create", "finding:review")));
    // 反向桩：若实现错误地按 catalog 展开，断言会看到 project:edit 而失败
    when(permissionService.catalog()).thenReturn(List.of(permission("project:edit", true)));

    Map<String, Object> me = controller.me("Bearer t");

    assertThat(me.get("permissions")).isEqualTo(List.of("scan:create", "finding:review"));
    assertThat(me)
        .as("不只新增 permissions：role 与 roles 也要在，其它字段保持原样")
        .containsEntry("id", 7L)
        .containsEntry("username", "alice")
        .containsEntry("displayName", "爱丽丝")
        .containsEntry("role", "USER")
        .containsEntry("roles", Set.of("USER"))
        .containsEntry("expiresAt", 123L)
        .containsEntry("tenantId", 1L);
  }

  @Test
  void 管理员展开全部启用权限且不含停用项() {
    // 多角色管理员（USER+ADMIN）：只要集合含 ADMIN 就走"恒有全部"，与纯 ADMIN 一致（R21）
    when(authService.currentUser(any())).thenReturn(session("ADMIN", "USER", "ADMIN"));
    // "管理员恒有全部"不依赖授权表：即使该角色的授权被清空，仍应展开全部启用权限
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of());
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
    assertThat(me.get("role")).isEqualTo("ADMIN");
    assertThat(me.get("roles")).isEqualTo(Set.of("USER", "ADMIN"));
  }

  @Test
  void 多角色用户返回角色数组与并集权限() {
    // 非管理员多角色：权限取每个角色的授权并集，主角色取字典序第一个
    when(authService.currentUser(any())).thenReturn(session("AUDITOR", "USER", "AUDITOR"));
    when(permissionService.grantedTo(Set.of("USER", "AUDITOR")))
        .thenReturn(new LinkedHashSet<>(List.of("finding:review", "scan:create")));

    Map<String, Object> me = controller.me("Bearer t");

    assertThat(me.get("role")).isEqualTo("AUDITOR");
    assertThat(me.get("roles")).isEqualTo(Set.of("USER", "AUDITOR"));
    assertThat(me.get("permissions"))
        .as("多角色权限是并集：只看 'AUDITOR' 或只看 'USER' 都会漏")
        .isEqualTo(List.of("finding:review", "scan:create"));
  }

  @Test
  void 角色缺失时权限为空且不影响其它字段() {
    when(authService.currentUser(any())).thenReturn(session(null));
    when(permissionService.grantedTo(anySet())).thenReturn(Set.of());

    Map<String, Object> me = controller.me(null);

    assertThat(me.get("permissions")).isEqualTo(List.of());
    assertThat(me.get("role")).isNull();
    assertThat(me.get("roles")).isEqualTo(Set.of());
    assertThat(me).containsEntry("username", "alice");
  }

  private static Map<String, Object> session(String role) {
    return session(role, role == null ? new String[] {} : new String[] {role});
  }

  private static Map<String, Object> session(String role, String... roles) {
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("id", 7L);
    user.put("username", "alice");
    user.put("displayName", "爱丽丝");
    user.put("role", role);
    user.put("roles", new LinkedHashSet<>(List.of(roles)));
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
