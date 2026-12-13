package com.opensca.api.permission;

import java.lang.reflect.Method;
import java.util.Set;

/**
 * 动作权限的纯静态判定。
 *
 * <p>为什么是静态纯函数：构造拦截器要一组依赖（Task 4 还会加 PermissionService），而"什么算
 * 放行"与它们无关。抽出来才能用纯 JUnit 直接锁住判定口径——沿用 {@code AuthInterceptor}
 * 里 {@code isAdminAction} 的做法：判定规则不该只有起 Spring 才能验。
 */
public final class PermissionGuard {

  private PermissionGuard() {}

  /**
   * 方法声明的所需权限。
   *
   * @param method 处理器方法，非 null
   * @return {@link RequirePermission#value()}；未标注该注解时返回 {@code null}，表示该端点到
   *     本判定为止不需要动作权限
   */
  public static String requiredPermission(Method method) {
    RequirePermission required = method.getAnnotation(RequirePermission.class);
    return required == null ? null : required.value();
  }

  /**
   * 当前角色是否被允许执行该权限对应的动作。
   *
   * <p>ADMIN 恒定放行：权限表配错时若连管理员都被拒，就没有人能从界面把权限改回来（死锁）。
   * 只认精确的 {@code "ADMIN"}——与 {@code AuthInterceptor} 的 {@code "ADMIN".equals(role)}
   * 同口径。大小写不同（{@code admin} / {@code ROLE_ADMIN}）或 null 一律按普通角色处理：
   * 宁可拒绝，也不能让一个笔误把动作放给所有人。
   *
   * @param role 当前角色（{@code sys_user.role}），可为 null
   * @param permission 所需权限串；null 表示无权限要求（无注解），直接放行
   * @param granted 角色已授予的权限串集合；在需要权限时（{@code permission} 非 null）为 null
   *     按未授予处理（fail-closed：拿不到授权就拒绝，不能让安全路径里的 NPE 变成 500）；
   *     不需要权限时与 ADMIN 都不看它
   * @return 放行返回 true，否则 false
   */
  public static boolean allows(String role, String permission, Set<String> granted) {
    if ("ADMIN".equals(role)) {
      return true;
    }
    if (permission == null) {
      return true;
    }
    if (granted == null) {
      return false;
    }
    return granted.contains(permission);
  }
}
