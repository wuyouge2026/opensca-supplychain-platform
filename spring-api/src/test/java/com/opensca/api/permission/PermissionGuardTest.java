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
    assertThat(PermissionGuard.allows((String) null, "finding:review", Set.of())).isFalse();
  }

  @Test
  void 集合里任一ADMIN即管理员全权() {
    // R21 的关键回归点：双角色用户（USER+ADMIN）必须与纯 ADMIN 行为一致。
    assertThat(PermissionGuard.allows(Set.of("USER", "ADMIN"), "finding:review", Set.of())).isTrue();
    assertThat(PermissionGuard.allows(Set.of("ADMIN", "AUDITOR"), "scan:create", null)).isTrue();
    // 管理员且无权限要求：仍然放行（不看集合）
    assertThat(PermissionGuard.allows(Set.of("ADMIN"), null, null)).isTrue();
  }

  @Test
  void 集合不含ADMIN时按授予集合判定() {
    assertThat(PermissionGuard.allows(Set.of("USER", "AUDITOR"), "finding:review", Set.of("finding:review")))
        .isTrue();
    assertThat(PermissionGuard.allows(Set.of("USER", "AUDITOR"), "finding:review", Set.of("scan:create")))
        .isFalse();
  }

  @Test
  void 空集合与null集合不改变授权集合的判定() {
    // 非 ADMIN 的结论只由 granted 决定（granted 本身就是按角色集合算出的并集，集合空时它也为空），
    // 这里锁住"空集合不是额外拒绝条件"，也锁住 fail-closed：granted 为 null 时拒绝。
    assertThat(PermissionGuard.allows(Set.of(), "finding:review", Set.of())).isFalse();
    assertThat(PermissionGuard.allows((Set<String>) null, "finding:review", null)).isFalse();
    assertThat(PermissionGuard.allows(Set.of(), "finding:review", Set.of("finding:review")))
        .isTrue();
    // 无权限要求时与集合无关：绝大多数只读端点走这条
    assertThat(PermissionGuard.allows(Set.of(), null, null)).isTrue();
  }

  @Test
  void 集合里的小写admin也不提权() {
    // 与单值重载同口径：大小写不同就不是管理员。集合里混进 'admin' 时，
    // 只要没有精确的 ADMIN，就按普通角色走授予集合。
    assertThat(PermissionGuard.allows(Set.of("admin"), "finding:review", Set.of())).isFalse();
    assertThat(PermissionGuard.allows(Set.of("admin", "USER"), "finding:review", Set.of()))
        .isFalse();
  }

  @Test
  void 授权集合缺失时按拒绝处理() {
    // 查询失败或调用方没给集合时不能 NPE：安全路径里的 NPE 会变成 500，
    // 而"拿不到授权"的正确结果是拒绝（403），不是崩掉。
    assertThat(PermissionGuard.allows("USER", "finding:review", null)).isFalse();
    // 其它输入的口径不变：管理员与"无权限要求"都不看集合
    assertThat(PermissionGuard.allows("ADMIN", "finding:review", null)).isTrue();
    assertThat(PermissionGuard.allows("USER", null, null)).isTrue();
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
