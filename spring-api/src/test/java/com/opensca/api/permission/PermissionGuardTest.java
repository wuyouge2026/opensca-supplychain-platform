package com.opensca.api.permission;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Method;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * 动作权限静态判定的口径测试。
 *
 * <p>为什么把判定抽成静态纯函数：拦截器真正执行判定时要 PermissionService 与请求上下文，
 * 但"什么算放行"与它们无关。抽出来才能在没有 Spring 上下文的纯单测里锁住最要紧的一条——
 * 只有精确的 {@code "ADMIN"} 恒定放行；大小写差异（{@code admin} / {@code ROLE_ADMIN}）与
 * 未知角色/null 一律按未授予处理。这里写错一个 equals，就是把全部动作放给普通用户。
 */
class PermissionGuardTest {

  @Test
  void 管理员恒定放行即使权限未授予() {
    assertThat(PermissionGuard.allows("ADMIN", "finding:review", Set.of())).isTrue();
  }

  @Test
  void 普通用户按授予集合判定() {
    assertThat(PermissionGuard.allows("USER", "finding:review", Set.of("finding:review"))).isTrue();
    assertThat(PermissionGuard.allows("USER", "finding:review", Set.of("scan:create"))).isFalse();
  }

  @Test
  void 角色大小写与未知角色按未授予处理() {
    // 只认 ADMIN 这一种管理员写法；'admin'、'ROLE_ADMIN' 都不算管理员，避免误放行
    assertThat(PermissionGuard.allows("admin", "finding:review", Set.of())).isFalse();
    assertThat(PermissionGuard.allows("ROLE_ADMIN", "finding:review", Set.of())).isFalse();
    assertThat(PermissionGuard.allows(null, "finding:review", Set.of())).isFalse();
  }

  @Test
  void 注解的方法返回权限串() throws Exception {
    Method m = PermissionGuardTest.class.getDeclaredMethod("decorated");
    assertThat(PermissionGuard.requiredPermission(m)).isEqualTo("finding:review");
  }

  @Test
  void 无注解的方法不需要权限() throws Exception {
    Method m = PermissionGuardTest.class.getDeclaredMethod("undecorated");
    assertThat(PermissionGuard.requiredPermission(m)).isNull();
    assertThat(PermissionGuard.allows("USER", null, Set.of())).isTrue();
  }

  @RequirePermission("finding:review")
  private void decorated() {}

  private void undecorated() {}
}
